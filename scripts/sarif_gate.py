#!/usr/bin/env python3
"""VibeSec：從工具 SARIF 推導閘門結果（gate JSON，schemas/gate-result.schema.json）。用於 G2、G3。

用法：
  python3 scripts/sarif_gate.py --gate G3 \
      --tool semgrep=_artifacts/x/semgrep.sarif --tool checkov=_artifacts/y/results_sarif.sarif \
      [--envcheck reports/g2-envcheck.json] [--scope diff|full] --out reports/g3-gate.json
  python3 scripts/sarif_gate.py selftest

--scope：工具掃描的範圍，寫進閘門結果的 scope。PR 只掃本次變更 → diff（預設，沒給就是 diff）；
  nightly 掃全歷史 → full。diff 範圍的 G2 不套用路徑型例外：PR 的每筆發現都是本次變更引入的（#163）。

規則對應：
  - SARIF rule／result properties 帶 vibesec_rule_id（或 properties.metadata.vibesec_rule_id）且在 cwe-map → 該規則
  - 工具規則 ID 取 result 的 ruleId，否則 rule.id，否則 ruleIndex／rule.index 指到的 tool.driver.rules 條目（#584）
  - SARIF ruleId 結尾是 vibesec.gN.x（semgrep 自訂規則）→ 規則檔 metadata.vibesec_rule_id（semgrep SARIF 不帶 metadata，
    由本 repo 規則檔反查）；否則該規則（-js / -supabase-js 變體歸回本名）
  - 否則以 config/catalogs/cwe-map.yaml 的 implemented_by（<tool>:<id>）對回 vibesec 規則
  - 都對不到 → 保留外部 ID（<tool>:<ruleId>），tier 取 blocking-policy 的 default_tier
tier：blocking-policy.yaml 的 blocking 清單 + tier_overrides[risk_tier]；exceptions（未過期）把 blocking 降為 advisory，發現保留。
狀態（incomplete ≠ pass，AGENTS.md #2）：
  有 blocking → fail；否則任一工具輸出缺席、無法解析或自報執行失敗（invocations executionSuccessful=false、
  沒寫 executionSuccessful 而 exitCode 非 0、toolExecutionNotifications／toolConfigurationNotifications 有 warning 以上的通知，
  見 sarif_notifications.py，#456、#584）、results 內有不是物件的項目、結果解析不出規則 ID（#584）→ incomplete；否則 → pass。
印出：閘門狀態一行，之後是各工具的執行通知清單（sarif_notifications 的格式；compare_ci 讀取）。
退出碼：0（寫出 gate JSON；狀態由 summary 依 mode 決定是否阻擋）；2 = 缺 PyYAML（無法判定）。
"""
from __future__ import annotations
import argparse, collections, fnmatch, json, pathlib, re, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
VARIANT = re.compile(r"-(supabase-)?js$")
VIBESEC_ID = re.compile(r"(vibesec\.g[0-6]\.[a-z0-9-]+)$")
# 每個閘門的控制與負責工具：控制的 state 由該工具是否跑完、是否有相關 blocking 發現決定
GATE_CONTROLS = {
    "G2": {"ASVS5-V13.3": ["gitleaks", "envcheck"]},
    "G3": {"ASVS5-V1.2": ["semgrep"], "ASVS5-V1.1": ["semgrep"], "ASVS5-V13.2": ["checkov", "trivy"],
           "ASVS5-V15.1": ["semgrep"]},
}

try:
    import yaml
except ImportError:
    print("工具缺席：PyYAML；無法判定閘門狀態（不視為通過）", file=sys.stderr)
    sys.exit(2)

sys.path.insert(0, str(ROOT / "scripts"))
from vibesec_policy import Policy, ProjectPolicy, load_policy  # noqa: E402  tier 的唯一來源
from gate_result import SCOPES, GateRun  # noqa: E402  閘門結果的外層欄位、tool 列與時間戳（#180）
import sarif_notifications  # noqa: E402  哪些執行通知算未完成（#456；nightly 也直接呼叫它的 CLI）
# 規則 ID 的解析與祕密遮罩共用一份（只用標準函式庫，semgrep 容器裡的 sarif_redact.py 也用，#564）
from sarif_redact import declared_rule_id, reported_rule_id, run_rules  # noqa: E402,F401

# 政策讀不到時閘門自己的 tool 列名稱：正常路徑只列外部工具（gitleaks、semgrep…），這一列代表產出結果的本程式
SELF_TOOL = "vibesec-sarif-gate"


def _yaml(p: pathlib.Path) -> dict:
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def load_context(policy: Policy) -> dict:
    """推導 gate JSON 用的資料：mode、tier、規則對應（cwe-map implemented_by）、控制。policy 由進入點建立一次傳入
    （vibesec_policy.load_policy；讀不到 → 呼叫端改用 unreadable_gate，不推導）。mode 取自 policy.mode（#201；以前另讀
    ROOT 的 vibesec.yaml、缺席時預設 shadow）。"""
    tier = policy.risk_tier
    blocking = policy.effective_blocking()
    rules = (_yaml(ROOT / "config/catalogs/cwe-map.yaml").get("rules") or {})
    impl: dict[str, set[str]] = collections.defaultdict(set)
    controls: dict[str, list[str]] = {}
    for rid, meta in rules.items():
        controls[rid] = list((meta or {}).get("control_ids") or [])
        for ref in (meta or {}).get("implemented_by") or []:
            t, _, ext = str(ref).partition(":")
            impl[f"{t}:{ext}"].add(rid)
    return {"mode": policy.mode, "risk_tier": tier, "blocking": blocking, "policy": policy,
            "default_tier": policy.default_tier, "impl": impl, "controls": controls,
            "semgrep_aliases": load_semgrep_aliases()}   # 政策例外不在這裡：呼叫端以 Policy.for_project(受驗樹) 傳入


def result_rule_ids(tool: str, result: dict, pol: dict, declared: str | None, rules: list[dict] | None = None) -> list[str]:
    """這筆 result 對到的規則 ID（map_rule）。declared 是 declared_rule_id 的結果（read_sarif 附在 _vibesec_rule_id）。
    工具規則 ID 取 read_sarif 附上的 _rule_id；沒有（原始 SARIF 的 result）→ 以 rules（run_rules(run)）當場解析。
    to_findings 與報告彙整的遮罩共用這一份，兩邊對同一筆 result 一定對到同一組規則。"""
    rid = result["_rule_id"] if isinstance(result.get("_rule_id"), str) else reported_rule_id(result, rules or [])
    return map_rule(tool, rid, pol, declared)


def _invocation_problems(inv: dict) -> list[str]:
    """一個 invocation 自報的執行失敗（SARIF 2.1.0 §3.20）。executionSuccessful 為 true → 採信（有些工具有發現就以非 0 結束）；
    為 false → 失敗；沒寫時看 exitCode，非 0 即失敗（#584：以前只看 executionSuccessful，exitCode 2 的掃描判成 pass）。
    欄位型別不對 → 無法判定，一樣算失敗（AGENTS.md 規則 2）。"""
    ok, code = inv.get("executionSuccessful"), inv.get("exitCode")
    out = []
    if ok is False:
        out.append("executionSuccessful=false")
    elif ok is not None and ok is not True:
        out.append("executionSuccessful 不是布林值")
    if ok is not True and code is not None:
        if not isinstance(code, int) or isinstance(code, bool):
            out.append("exitCode 不是整數")
        elif code != 0:
            out.append(f"exitCode={code}")
    return out


def read_sarif(path: pathlib.Path) -> tuple[list[dict] | None, str | None]:
    """回傳 (results, 錯誤)。檔案缺席或無法解析 → (None, 原因)。
    工具自報執行失敗（invocations[] 的 executionSuccessful == false、沒寫 executionSuccessful 而 exitCode 非 0，或
    toolExecutionNotifications／toolConfigurationNotifications 有 warning 以上的通知）、results 內有不是物件的項目、
    結果解析不出規則 ID → (results, 原因)：結果可能不完整，發現照算，但該工具不算跑完（incomplete ≠ pass）。
    每筆 result 附 `_rule_id`（reported_rule_id：工具規則 ID，解析不出來為空字串）與 `_vibesec_rule_id`
    （SARIF rule／result 的 properties.vibesec_rule_id，或 properties.metadata.vibesec_rule_id）。"""
    data, problem = sarif_notifications.load(path)   # 檔案、JSON、runs 的結構檢查只有一份（和工具通知清單共用）
    if data is None:
        return None, problem
    runs = data["runs"]
    out, failed = [], []
    not_objects = unresolved = 0
    for run in runs:
        for inv in run.get("invocations") or []:
            if isinstance(inv, dict):   # 不是物件的 invocation 由 sarif_notifications 記成一則通知
                failed += _invocation_problems(inv)
        rules = run_rules(run)
        # SARIF 2.1.0 §3.14.23：results 缺席或為 null 代表分析沒有完成；空陣列才代表「沒有發現」。
        # 實測 semgrep／checkov／gitleaks／trivy 乾淨掃描都輸出 "results": []。
        if run.get("results") is None:
            failed.append("run 缺 results（分析未完成）")
            continue
        results = run["results"]
        if not isinstance(results, list):
            return None, f"{path.name} 的 results 不是陣列（不是有效的 SARIF）"
        for r in results:
            if not isinstance(r, dict):   # 看不懂的項目可能是一筆發現：不靜默略過（#584）
                not_objects += 1
                continue
            rid, declared = reported_rule_id(r, rules), declared_rule_id(r, rules)
            if not rid and not declared:
                unresolved += 1
            out.append(dict(r, _rule_id=rid, _vibesec_rule_id=declared))
    if not_objects:
        failed.append(f"results 內有 {not_objects} 個項目不是物件（無法判讀，可能漏掉發現）")
    if unresolved:
        failed.append(f"{unresolved} 筆結果解析不出規則 ID（沒有 ruleId、rule.id，ruleIndex 也對不到 tool.driver.rules），無法決定 tier")
    # warning 以上的執行通知一律算未完成（#456，fail-closed）：工具剖析失敗、規則逾時、不認得的通知，都代表有規則
    # 在某個檔案上沒有實際跑完。以前只認 error 等級與「文字含 timeout」，被引用的 shell 內容會誤判成逾時
    notes = sarif_notifications.incomplete_notifications(data)
    if notes:
        failed.append(sarif_notifications.summarize(notes))
    if failed:
        return out, f"{path.name} 回報工具執行未成功：" + "；".join(dict.fromkeys(failed))
    return out, None


def _location(r: dict) -> str:
    for loc in r.get("locations") or []:
        uri = ((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
        if uri:
            return re.sub(r"^(file://)?(/github/workspace/|\./)", "", uri)
    return ""


def _start_line(r: dict) -> int | None:
    for loc in r.get("locations") or []:
        line = ((loc.get("physicalLocation") or {}).get("region") or {}).get("startLine")
        if type(line) is int and line >= 1:
            return line
    return None


_SEMGREP_TABLE_WITHOUT_RLS = "vibesec.g4.supabase-table-without-rls"


def filter_crossfile_rls(results: list[dict], target_root: pathlib.Path | None) -> list[dict]:
    """過濾 semgrep 單檔規則 supabase-table-without-rls 的跨檔啟用誤報（#635，方案 2）：
    重用 g4_static 的 SQL 解析與同一個 migrations 目錄依檔名排序邏輯。
    任何讀檔失敗、路徑超出 target_root 或無法確認該表於後續檔啟用 → 保留該筆發現（fail-closed，AGENTS.md 規則 2）。"""
    if target_root is None or not target_root.is_dir():
        return results
    if not any(_SEMGREP_TABLE_WITHOUT_RLS in str(r.get("ruleId") or "") for r in results):
        return results
    from g4_static import SQL_AMBIGUOUS, SQL_CREATE, SQL_DROP, SQL_ENABLE, SQL_QNAME, sql_code, sql_table_key
    root_resolved = target_root.resolve()
    cache: dict[pathlib.Path, tuple[dict[str, set[tuple[str, str]]], dict[str, set[tuple[str, str]]], dict[tuple[str, int], set[tuple[str, str]]]] | None] = {}

    def scan_mig_dir(mig_dir: pathlib.Path):
        if mig_dir in cache:
            return cache[mig_dir]
        try:
            sql_files = sorted(
                (p for p in mig_dir.rglob("*.sql") if p.is_file() and p.resolve().is_relative_to(root_resolved)),
                key=lambda p: p.resolve().relative_to(root_resolved).as_posix(),
            )
            live: dict[tuple[str, str], list] = {}
            created_in_file: dict[str, set[tuple[str, str]]] = {}
            created_on_line: dict[tuple[str, int], set[tuple[str, str]]] = {}
            for f in sql_files:
                rel = f.resolve().relative_to(root_resolved).as_posix()
                raw = f.read_text(encoding="utf-8")
                body = sql_code(raw)
                stmts = raw if SQL_AMBIGUOUS.search(raw) else body
                creates = []
                for m in SQL_CREATE.finditer(stmts):
                    key = sql_table_key(m.group(1))
                    creates.append((m.start(), "create", key))
                    created_in_file.setdefault(rel, set()).add(key)
                    line_no = stmts.count("\n", 0, m.start()) + 1
                    created_on_line.setdefault((rel, line_no), set()).add(key)
                events = creates + [(m.start(), "enable", sql_table_key(m.group(1))) for m in SQL_ENABLE.finditer(body)] \
                    + [(m.start(), "drop", sql_table_key(t.group(0))) for m in SQL_DROP.finditer(body)
                       for t in re.finditer(SQL_QNAME, m.group(1))]
                for _, act, key in sorted(events):
                    if act == "create":
                        live[key] = [rel, False]
                    elif act == "enable" and key in live:
                        live[key][1] = True
                    elif act == "drop":
                        live.pop(key, None)
            unprotected: dict[str, set[tuple[str, str]]] = {}
            for key, (rel, enabled) in live.items():
                if not enabled:
                    unprotected.setdefault(rel, set()).add(key)
            cache[mig_dir] = (unprotected, created_in_file, created_on_line)
        except (OSError, UnicodeDecodeError):
            cache[mig_dir] = None
        return cache[mig_dir]

    out: list[dict] = []
    for r in results:
        rid = str(r.get("ruleId") or "")
        if _SEMGREP_TABLE_WITHOUT_RLS not in rid:
            out.append(r)
            continue
        loc = _location(r)
        if not loc:
            out.append(r)
            continue
        try:
            fp = (root_resolved / loc).resolve()
            if not fp.is_file() or not fp.is_relative_to(root_resolved):
                out.append(r)
                continue
            rel = fp.relative_to(root_resolved).as_posix()
        except OSError:
            out.append(r)
            continue
        segs = rel.split("/")
        mig_indices = [i for i, s in enumerate(segs[:-1]) if s == "migrations"]
        if not mig_indices:
            out.append(r)
            continue
        mig_dir = root_resolved.joinpath(*segs[:mig_indices[-1] + 1])
        state = scan_mig_dir(mig_dir)
        if state is None:
            out.append(r)
            continue
        unprotected, created_in_file, created_on_line = state
        if rel not in created_in_file:
            out.append(r)
            continue
        unprot_in_file = unprotected.get(rel, set())
        if not unprot_in_file:
            continue   # 此檔建立的所有表在同一個 migrations 目錄後續檔皆已啟用 RLS（或已 drop）
        line = _start_line(r)
        line_tables = created_on_line.get((rel, line)) if line is not None else None
        if line_tables and line_tables.isdisjoint(unprot_in_file):
            continue   # 此行建立的表已於後續檔啟用 RLS，同檔其他未啟用的表仍保留發現
        out.append(r)
    return out


def load_semgrep_aliases() -> dict[str, str]:
    """本 repo semgrep 規則檔（vibesec.yaml g3_sast_iac.semgrep_rules 中的本地路徑）的 id → metadata.vibesec_rule_id。
    semgrep 的 SARIF 不帶自訂 metadata（rules[].properties 只有 precision、tags），只能從規則檔反查。"""
    out: dict[str, str] = {}
    cfg = ((_yaml(ROOT / "vibesec.yaml").get("gates") or {}).get("g3_sast_iac") or {})
    for ref in cfg.get("semgrep_rules") or ["config/semgrep/vibesec-rules.yaml"]:
        p = ROOT / str(ref)
        if str(ref).startswith(("p/", "r/")) or not p.is_file():
            continue
        for r in _yaml(p).get("rules") or []:
            vid = ((r or {}).get("metadata") or {}).get("vibesec_rule_id")
            if isinstance(r, dict) and r.get("id") and isinstance(vid, str):
                out[str(r["id"])] = vid
    return out


def map_rule(tool: str, rule_id: str, pol: dict, declared: str | None = None) -> list[str]:
    # 1) SARIF 自帶 vibesec_rule_id；2) 本 repo 規則檔的 metadata.vibesec_rule_id（semgrep）；
    # 只採用 cwe-map 有登錄的 ID（AGENTS.md #3），否則回到原本的對應邏輯
    known = pol.get("controls") or {}
    if declared and declared in known:
        return [declared]
    m = VIBESEC_ID.search(rule_id or "")
    if m:
        alias = (pol.get("semgrep_aliases") or {}).get(m.group(1))
        if alias and alias in known:
            return [alias]
        return [VARIANT.sub("", m.group(1))]
    key = f"{tool}:{rule_id}"
    mapped = set(pol["impl"].get(key, set()))
    if not mapped:   # 萬用字元（例如 gitleaks:*：useDefault 載入的內建規則）；精確對應優先
        for pat, rids in pol["impl"].items():
            if "*" in pat and fnmatch.fnmatchcase(key, pat):
                mapped |= rids
    return sorted(mapped) or [key]


def to_findings(tool: str, results: list[dict], pol: dict, project: ProjectPolicy) -> list[dict]:
    out = []
    for r in results:
        loc = _location(r)
        for rid in result_rule_ids(tool, r, pol, r.get("_vibesec_rule_id")):
            c = project.classify(rid, loc)   # tier 唯一來源；命中例外 → advisory、發現保留
            f = {"rule_id": rid, "tool": tool, "location": loc, "policy_tier": c["policy_tier"]}
            if c["exception"]:
                f["exception"] = c["exception"]   # 各閘門相同的固定形狀
            out.append(f)
    return out


def env_findings(d: dict, pol: dict) -> list[dict]:
    """g2-envcheck.json（scripts/env_guard.py record()）→ 發現。.gitignore 少規則記一筆 env-not-ignored；
    已提交的機密檔每個檔一筆 env-committed（以前併進 env-not-ignored，位置也只寫 .gitignore）。
    舊格式沒有 committed 欄位時照舊只看 env_gitignore_fail。"""
    out = []
    if d.get("env_gitignore_fail"):
        rid = d.get("rule_id") or "vibesec.g2.env-not-ignored"
        out.append({"rule_id": rid, "tool": "envcheck", "location": ".gitignore", "policy_tier": pol["policy"].tier(rid)})
    for path in d.get("committed") or []:
        rid = d.get("committed_rule_id") or "vibesec.g2.env-committed"
        out.append({"rule_id": rid, "tool": "envcheck", "location": str(path), "policy_tier": pol["policy"].tier(rid)})
    return out


def unreadable_gate(gate: str, problem: str, *, scope: str, started: str | None = None) -> dict:
    """政策檔讀不到：不讀工具結果、不分類任何發現；閘門的每個控制 untested 並寫明未完成原因（incomplete ≠ pass），
    tool 列只有本程式一列 error（GateRun.unreadable）。mode 取自政策，政策讀不到（含 mode 缺席或不合法，#200）就是 mode
    不明 → 記為 enforce（GateRun.unreadable；阻擋判定另讀受信任樹的 mode）。以前另讀 ROOT 的 vibesec.yaml。"""
    run = GateRun(gate, controls=list(GATE_CONTROLS[gate]), mode=None, scope=scope, started_at=started)
    return run.unreadable(problem, tool_name=SELF_TOOL)


def run_scan(gate: str, gate_path: pathlib.Path, scan) -> tuple[dict, bool]:
    """g2_secrets／g3_sast 的 main 共用（#496）：先刪 --gate 指定的舊檔，再執行 scan() 並寫出閘門結果 → (閘門結果, 未完成)。
    以前 main 只在 scan 成功後寫檔：scan 崩潰時舊的 gate 檔（可能是 pass）留著，被 harness 或報告彙整當成這次的結論，
    traceback 的 exit 1 依文件又等於「有 blocking」。
    - scan() 拋未預期的例外 → 閘門 incomplete，原因寫出例外類型與訊息，未完成＝True（呼叫端 exit 2）。
    - 閘門結果寫不出來 → 舊檔已刪、不留殘檔，未完成＝True。"""
    gate_path = pathlib.Path(gate_path)

    def remove() -> bool:   # 刪不掉的舊檔（權限、上層不是目錄）＝ 寫入也會失敗，由下方的寫檔錯誤收尾
        try:
            gate_path.unlink(missing_ok=True)
            return True
        except OSError:
            return not gate_path.exists()   # 上層不是目錄 → 根本沒有舊檔
    remove()
    crashed = False
    try:
        g = scan()
    except Exception as e:   # noqa: BLE001  任何未預期的例外都收成 incomplete，不得 traceback（exit 1 會被讀成 blocking）
        why = f"{gate} 執行時發生未預期的例外（{type(e).__name__}：{str(e)[:300]}），本次結果不可採信"
        g, crashed = unreadable_gate(gate, why, scope="full"), True
    try:
        gate_path.parent.mkdir(parents=True, exist_ok=True)
        gate_path.write_text(json.dumps(g, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as e:
        print(f"{gate} 閘門結果無法寫入 {gate_path}（{type(e).__name__}：{e}）", file=sys.stderr)
        if not remove():
            print(f"{gate} 舊的閘門結果 {gate_path} 也無法刪除：不得採信該檔", file=sys.stderr)
        crashed = True
    return g, crashed


def context_or_unreadable(gate: str, policy_root: pathlib.Path, started: str, **gate_fields) -> tuple[dict | None, dict | None]:
    """掃描入口（g2_secrets、g3_sast）：以 policy_root 的政策建立一次推導資料 → (load_context 的結果, None)；
    政策讀不到 → (None, unreadable_gate 加上 gate_fields)，呼叫端直接回傳它、不跑工具。"""
    policy, problem = load_policy(policy_root)
    if problem:
        return None, dict(unreadable_gate(gate, problem, scope="full", started=started), **gate_fields)
    return load_context(policy), None


def stale_gate_selftest(gate_module, gate: str) -> list[str]:
    """selftest 用（g2_secrets、g3_sast，#496）：預先放一份 pass 的舊 gate 檔、讓 gate_module.scan 拋例外，經 main() 執行 →
    退出碼 2、舊檔已被 incomplete 覆寫（含例外類型），不得 traceback。"""
    fails = []
    real = gate_module.scan
    with tempfile.TemporaryDirectory() as d:
        gp = pathlib.Path(d, f"{gate}.json")
        gp.write_text(json.dumps({"gate": gate, "status": "pass"}), encoding="utf-8")
        def boom(*a, **k):
            raise KeyError("selftest boom")
        gate_module.scan = boom
        import contextlib, io
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = gate_module.main(["--target", d, "--out-dir", str(pathlib.Path(d, "out")), "--gate", str(gp)])
        except BaseException as e:   # noqa: BLE001  被測的就是「不得崩潰」
            rc = f"例外 {type(e).__name__}"
        finally:
            gate_module.scan = real
        g = json.loads(gp.read_text(encoding="utf-8")) if gp.is_file() else {}
        if rc != 2 or g.get("status") != "incomplete" or "KeyError" not in (g.get("status_reason") or ""):
            fails.append(f"{gate}：舊 gate 檔是 pass、scan 拋例外 → main 退出碼 2、舊檔被 incomplete 覆寫並寫明例外類型（#496；"
                         f"得到 {rc}、{g.get('status')}：{g.get('status_reason')}）")
        # 掃描本身 pass、但 gate 檔寫不出去（上層是一般檔案）→ 退出碼仍須是 2：沒有 gate 檔可讀，不能回 0
        blocker = pathlib.Path(d, "blocker")
        blocker.write_text("", encoding="utf-8")
        gate_module.scan = lambda *a, **k: {"gate": gate, "status": "pass", "status_reason": "",
                                             "findings_count": {"blocking": 0, "advisory": 0}}
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = gate_module.main(["--target", d, "--out-dir", str(pathlib.Path(d, "out")),
                                       "--gate", str(blocker / f"{gate}.json")])
        except BaseException as e:   # noqa: BLE001
            rc = f"例外 {type(e).__name__}"
        finally:
            gate_module.scan = real
        if rc != 2:
            fails.append(f"{gate}：scan 回 pass 但 gate 檔寫不出去 → main 退出碼須為 2（#496；得到 {rc}）")
    return fails


def main_with_policy(gate_module, policy_root: pathlib.Path, d: pathlib.Path, *tool_envs: str) -> tuple[int, list[str]]:
    """selftest 用（g2_secrets、g3_sast）：以 policy_root 的政策經 gate_module.main() 掃描空的暫存 repo；tool_envs 指向
    會留下記號檔的工具替身。回傳 (退出碼, 被執行的替身)。不新增命令列參數：暫時把 gate_module.scan 換成帶 policy_root 的版本。"""
    import contextlib, functools, io, os, stat, subprocess
    repo, marks = d / "main-repo", d / "marks"
    repo.mkdir(); marks.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    env_saved = {k: os.environ.get(k) for k in tool_envs}
    for k in tool_envs:
        fake = d / f"fake-{k}"
        fake.write_text(f"#!/bin/sh\ntouch '{marks / k}'\n", encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        os.environ[k] = str(fake)
    real_scan = gate_module.scan
    gate_module.scan = functools.partial(real_scan, policy_root=policy_root)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = gate_module.main(["--target", str(repo), "--out-dir", str(d / "main-out"), "--gate", str(d / "main-gate.json")])
    finally:
        gate_module.scan = real_scan
        for k, v in env_saved.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
    return rc, sorted(p.name for p in marks.iterdir())


def derive(gate: str, tools: dict[str, pathlib.Path], envcheck: pathlib.Path | None, pol: dict,
           project: ProjectPolicy, started: str | None = None, target_root: pathlib.Path | None = None) -> dict:
    """project：受驗樹的政策例外（Policy.for_project），必填；外部專案的 project 沒有任何例外。
    閘門結果的 scope 取自 project.scope（建立 project 時決定的掃描範圍）：只有一份，例外的套用與記錄的範圍不會不一致。"""
    run = GateRun(gate, controls=list(GATE_CONTROLS[gate]), mode=pol["mode"], scope=project.scope,
                  risk_tier=pol["risk_tier"], started_at=started)
    findings = []
    ran: set[str] = set()
    # 閘門的每個負責工具都必須提供結果：沒列在 --tool 的工具以前被當成「不需要」而 pass（第四次審視 S-3）
    required = {o for owners in GATE_CONTROLS.get(gate, {}).values() for o in owners}
    for name in sorted(required - set(tools) - {"envcheck"}):
        run.tool(name, "missing")
        run.problem(f"{name}：未提供結果檔（--tool {name}=… 缺席）")
    if "envcheck" in required and envcheck is None:
        run.problem("envcheck：未提供 g2-envcheck.json")
    for name, path in tools.items():
        results, err = read_sarif(path)
        state = "ran" if err is None else ("missing" if results is None and "不存在" in err else "error")
        run.tool(name, state, output_ref=str(path))
        if err:
            run.problem(f"{name}：{err}")
        if results is None:
            continue
        if err is None:   # 工具自報失敗：發現照算，但不算跑完（負責的控制記 untested）
            ran.add(name)
        if gate == "G3" and name == "semgrep":
            results = filter_crossfile_rls(results, target_root)
        findings += to_findings(name, results, pol, project)
    if envcheck is not None:
        try:
            d = json.loads(envcheck.read_text(encoding="utf-8"))
            if not isinstance(d, dict) or "env_gitignore_fail" not in d:
                raise json.JSONDecodeError("缺 env_gitignore_fail 欄位", "", 0)   # 空物件不是「檢查通過」
            # error：git 無法列出追蹤檔，不知道有沒有提交 .env → 工具未完成（incomplete），不是「沒有已提交的檔」
            if d.get("error"):
                run.problem(f"envcheck：{d['error']}")
            else:
                ran.add("envcheck")
            run.tool("envcheck", "error" if d.get("error") else "ran", output_ref=str(envcheck))
            findings += env_findings(d, pol)
        except (OSError, json.JSONDecodeError) as e:
            run.tool("envcheck", "missing" if isinstance(e, OSError) else "error", output_ref=str(envcheck))
            run.problem(f"envcheck：{envcheck.name} 缺席或無法解析")
    blocking = [f for f in findings if f["policy_tier"] == "blocking"]
    advisory = len(findings) - len(blocking)
    for ctl, owners in GATE_CONTROLS[gate].items():
        if not all(o in ran for o in owners):
            state, why = "untested", "負責工具未完成：" + "、".join(o for o in owners if o not in ran)
        elif any(ctl in pol["controls"].get(f["rule_id"], []) for f in blocking):
            state, why = "fail", None
        else:
            state, why = "pass", None
        run.cover(ctl, state, why)
    # 狀態由 gate_verdict.verdict 判定（GateRun.result；blocking 優先 fail、工具未完成或控制未實測 → incomplete）；
    # blocking 摘要與例外說明只是附註，不影響狀態
    run.count(blocking=len(blocking), advisory=advisory)
    if blocking:
        top = collections.Counter(f["rule_id"] for f in blocking).most_common(5)
        run.note("blocking：" + "、".join(f"{r}×{n}" for r, n in top))
    for n in project.report(findings, gate):   # 命中筆數與本閘門忽略的例外（各閘門相同的文字）
        run.note(n)
    return run.result()


# ------------------------------------------------------------------ selftest
def _cli(argv: list[str], out: pathlib.Path, **kw) -> tuple[int, dict]:
    """selftest 用：執行命令列，回傳 (退出碼, 寫出的閘門結果；沒寫出 → {})。用法錯誤（argparse 的 SystemExit）記成退出碼；
    其他例外記成退出碼 -1 與 {"_error": …}，讓斷言回報 FAIL，不讓 selftest 中斷。"""
    import contextlib, io
    out.unlink(missing_ok=True)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            rc = main([*argv, "--out", str(out)], **kw)
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else 2
        except Exception as e:   # noqa: BLE001  被測的程式崩潰也要記成 FAIL
            return -1, {"_error": f"{type(e).__name__}: {e}"}
    return rc, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else {})


def selftest() -> list[str]:
    from jsonschema import Draft202012Validator
    fails: list[str] = []
    schema = Draft202012Validator(json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")),
                                  format_checker=Draft202012Validator.FORMAT_CHECKER)
    pol = load_context(Policy(ROOT))
    sarif = lambda *res: {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": list(res)}]}
    res = lambda rid, uri="app/x.py": {"ruleId": rid, "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}
    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        def run(gate, files: dict, env=None, scope="full"):
            tools = {}
            for name, content in files.items():
                p = D / f"{gate}-{name}.sarif"
                if content is None:
                    p.unlink(missing_ok=True)
                else:
                    p.write_text(json.dumps(content) if isinstance(content, dict) else content, encoding="utf-8")
                tools[name] = p
            e = None
            if env is not None:
                e = D / "env.json"; e.write_text(json.dumps(env), encoding="utf-8")
            g = derive(gate, tools, e, pol, pol["policy"].for_project(ROOT, scope=scope))
            errs = sorted(schema.iter_errors(g), key=str)
            if errs:
                fails.append(f"{gate} gate JSON 不符 schema：{errs[0].message}")
            return g
        g = run("G3", {"semgrep": sarif(), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "pass":
            fails.append(f"三個工具都跑完且無發現 → pass（得到 {g['status']}）")
        g = run("G3", {"semgrep": sarif(res("config.semgrep.vibesec.g3.sql-string-concat")), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "fail" or g["findings_count"]["blocking"] != 1:
            fails.append("semgrep 命中 blocking 規則 → fail")
        if next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V1.2")["state"] != "fail":
            fails.append("blocking 發現對應的控制 → coverage fail")
        g = run("G3", {"semgrep": sarif(res("vibesec.g3.xss-innerhtml-js")), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "pass" or g["findings_count"]["advisory"] != 1:
            fails.append("advisory 規則（含 -js 變體）→ pass 且記 advisory")
        g = run("G3", {"semgrep": sarif(), "checkov": sarif(res("CKV2_VIBESEC_1", "infra/main.tf")), "trivy": sarif()})
        if g["status"] != "fail":
            fails.append("checkov 經 implemented_by 對到 blocking 規則（imdsv1）→ fail")
        g = run("G3", {"semgrep": sarif(res("python.lang.security.audit.foo")), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "pass" or g["findings_count"]["advisory"] != 1:
            fails.append("對不到目錄的外部規則 → default_tier advisory")
        g = run("G3", {"semgrep": sarif(), "checkov": None, "trivy": sarif()})
        if g["status"] != "incomplete" or "checkov" not in (g["status_reason"] or ""):
            fails.append("工具輸出缺席 → incomplete（不是 pass）")
        if next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V13.2")["state"] != "untested":
            fails.append("負責工具缺席的控制 → coverage untested")
        g = run("G3", {"semgrep": "{not json", "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "incomplete":
            fails.append("SARIF 無法解析 → incomplete")
        g = run("G3", {"semgrep": sarif(res("vibesec.g3.command-injection")), "checkov": None, "trivy": sarif()})
        if g["status"] != "fail" or "另有未完成項目" not in (g["status_reason"] or "") or "checkov" not in (g["status_reason"] or ""):
            fails.append("有 blocking 又有工具缺席 → fail，且理由寫出缺席工具")
        bad_run = lambda inv: {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": [],
                                                             "invocations": [inv]}]}
        g = run("G3", {"semgrep": bad_run({"executionSuccessful": False}), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "incomplete" or "executionSuccessful" not in (g["status_reason"] or ""):
            fails.append(f"invocations executionSuccessful=false → incomplete（得到 {g['status']}）")
        if next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V1.2")["state"] != "untested":
            fails.append("工具自報失敗 → 負責的控制 untested")
        g = run("G3", {"semgrep": bad_run({"executionSuccessful": True, "toolExecutionNotifications": [
            {"level": "error", "message": {"text": "Timeout when running rule"}}]}), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "incomplete":
            fails.append(f"toolExecutionNotifications level error → incomplete（得到 {g['status']}）")
        # #456：warning 以上的通知一律算未完成（fail-closed）；note 以下不算
        g = run("G3", {"semgrep": bad_run({"executionSuccessful": True, "toolExecutionNotifications": [
            {"level": "warning", "message": {"text": "x"}}]}), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "incomplete" or "其他通知" not in (g["status_reason"] or ""):
            fails.append(f"不認得的 warning 等級通知 → incomplete，原因寫其他通知（得到 {g['status']}：{g['status_reason']}）")
        g = run("G3", {"semgrep": bad_run({"executionSuccessful": True, "toolExecutionNotifications": [
            {"level": "note", "message": {"text": "x"}}]}), "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "pass":
            fails.append(f"只有 note 等級的通知 → 仍可 pass（得到 {g['status']}）")
        ime = lambda f, body="": {"level": "warning", "descriptor": {"id": "Internal matching error"}, "message": {
            "text": f"Internal matching error when running r.gha-curl-pipe-shell on {f}:\n An error occurred{body}"}}
        g = run("G3", {"semgrep": bad_run({"executionSuccessful": True, "toolExecutionNotifications": [
            ime(".github/workflows/a.yml", "\nset +e\ntimeout 1800 npx promptfoo"), ime(".github/workflows/a.yml"),
            ime(".github/workflows/b.yml"),
            {"level": "warning", "descriptor": {"id": "Syntax error"}, "message": {
                "text": "Syntax error at line .github/workflows/c.yml:457:\n When parsing a snippet as Bash in rule 'r.x'"}}]}),
            "checkov": sarif(), "trivy": sarif()})
        why = g["status_reason"] or ""
        if g["status"] != "incomplete" or "逾時" in why or "Internal matching error 3" not in why \
                or ".github/workflows/a.yml、.github/workflows/b.yml" not in why or "Syntax error 1" not in why \
                or ".github/workflows/c.yml" not in why:
            fails.append(f"引用 timeout 的 Internal matching error 不算逾時，原因依種類與檔案彙整（得到 {g['status']}：{why}）")
        if "工具剖析失敗" not in why:
            fails.append(f"剖析類的通知在原因裡標上「工具剖析失敗」（得到 {why}）")
        if next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V1.2")["state"] != "untested":
            fails.append("工具通知 → 負責的控制 untested（工具層級，#456）")
        (D / "G3-semgrep.sarif").write_bytes(b'{"version": "2.1.0", "runs": [\xff]}')   # 不是 UTF-8：以前會崩潰
        try:
            st = derive("G3", {"semgrep": D / "G3-semgrep.sarif", "checkov": D / "G3-checkov.sarif", "trivy": D / "G3-trivy.sarif"},
                        None, pol, pol["policy"].for_project(ROOT, scope="full"))["status"]
        except Exception as e:   # noqa: BLE001
            st = f"例外 {type(e).__name__}"
        if st != "incomplete":
            fails.append(f"SARIF 不是 UTF-8 → incomplete，不崩潰（得到 {st}）")
        g = run("G3", {"semgrep": bad_run({"executionSuccessful": True, "toolExecutionNotifications": [
            {"level": "warning", "message": {"text": "Timeout when running vibesec.g3.command-injection on big.py"}}]}),
            "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "incomplete" or "Timeout" not in (g["status_reason"] or ""):
            fails.append(f"semgrep 規則逾時（warning 等級）→ 該檔未分析 → incomplete（得到 {g['status']}）")
        # 空 runs、run 缺 results、results 為 null：SARIF 規範上代表分析未完成，不是「沒有發現」（以前三者都判 pass）
        for why, doc in (("runs 為空", {"version": "2.1.0", "runs": []}),
                         ("run 缺 results", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}}]}),
                         ("results 為 null", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": None}]})):
            g = run("G3", {"semgrep": doc, "checkov": sarif(), "trivy": sarif()})
            if g["status"] != "incomplete" or next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V1.2")["state"] != "untested":
                fails.append(f"{why} → incomplete、負責控制 untested（得到 {g['status']}）")
        g = run("G2", {"gitleaks": {"version": "2.1.0", "runs": []}}, env={"env_gitignore_fail": 0})
        if g["status"] != "incomplete":
            fails.append(f"G2 gitleaks runs 為空 → incomplete（得到 {g['status']}）")
        g = run("G3", {"semgrep": {"version": "2.1.0", "runs": ["oops"]}, "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "incomplete":
            fails.append("runs 內含非物件 → 無效 SARIF → incomplete（不得丟出例外）")
        if map_rule("semgrep", "config.semgrep.vibesec.g4.supabase-table-without-rls", pol) != ["vibesec.g4.supabase-rls-disabled"]:
            fails.append("supabase-table-without-rls 應依規則檔 metadata.vibesec_rule_id 歸到 vibesec.g4.supabase-rls-disabled")
        if map_rule("semgrep", "config.semgrep.vibesec.g3.xss-unescaped-render-py", pol) != ["vibesec.g3.xss-innerhtml"]:
            fails.append("xss-unescaped-render-py 應歸到 vibesec.g3.xss-innerhtml")
        if map_rule("semgrep", "x.vibesec.g3.sql-string-concat-js", pol) != ["vibesec.g3.sql-string-concat"]:
            fails.append("-js 變體仍歸回本名")
        tagged = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t", "rules": [
            {"id": "custom-1", "properties": {"metadata": {"vibesec_rule_id": "vibesec.g3.command-injection"}}}]}},
            "results": [res("custom-1")]}]}
        g = run("G3", {"semgrep": tagged, "checkov": sarif(), "trivy": sarif()})
        if g["status"] != "fail":
            fails.append(f"SARIF rule properties.metadata.vibesec_rule_id 應被採用（command-injection blocking → fail；得到 {g['status']}）")
        # L3：tier_overrides 把 vibesec.g4.supabase-rls-disabled 升為 blocking；建表未啟用 RLS 的 semgrep 規則要吃到這個升級
        run("G3", {"semgrep": sarif(res("config.semgrep.vibesec.g4.supabase-table-without-rls", "supabase/migrations/1.sql")),
                "checkov": sarif(), "trivy": sarif()})
        l3 = Policy(ROOT, risk_tier="L3")
        g = derive("G3", {k: D / f"G3-{k}.sarif" for k in ("semgrep", "checkov", "trivy")}, None,
                   dict(pol, policy=l3), l3.for_project(ROOT, scope="diff"))
        if g["status"] != "fail" or g["findings_count"]["blocking"] != 1:
            fails.append(f"L3 下 supabase-table-without-rls → supabase-rls-disabled blocking → fail（得到 {g['status']}）")
        g = run("G2", {"gitleaks": sarif()}, env={"rule_id": "vibesec.g2.env-not-ignored", "env_gitignore_fail": 0})
        if g["status"] != "pass":
            fails.append("G2 無發現 → pass")
        g = run("G2", {"gitleaks": sarif(res("vibesec-openai-api-key", "app/llm.py"))}, env={"env_gitignore_fail": 0})
        if g["status"] != "fail":
            fails.append("gitleaks 經 implemented_by 對到 hardcoded-secret（blocking）→ fail")
        g = run("G2", {"gitleaks": sarif(res("aws-access-token", "app/cfg.py"), res("private-key", "deploy/id_rsa"))}, env={"env_gitignore_fail": 0})
        if g["status"] != "fail" or g["findings_count"]["blocking"] != 2:
            fails.append("gitleaks 內建規則（aws-access-token、private-key）經 gitleaks:* 對到 hardcoded-secret → blocking fail")
        g = run("G2", {"gitleaks": sarif(res("vibesec-openai-api-key", "examples/vulnapp/app/main.py"))}, env={"env_gitignore_fail": 0})
        if g["status"] != "pass" or g["findings_count"]["advisory"] < 1 or "例外" not in (g["status_reason"] or "") or g["scope"] != "full":
            fails.append("full 範圍：blocking-policy 例外 → 降為 advisory、發現保留、理由註明")
        # #163：diff 範圍（PR 只掃本次變更）→ 例外不放行本次引入的發現：維持 blocking、status_reason 寫明
        g = run("G2", {"gitleaks": sarif(res("vibesec-openai-api-key", "examples/vulnapp/app/main.py"))}, env={"env_gitignore_fail": 0},
                scope="diff")
        if g["status"] != "fail" or g["findings_count"]["blocking"] < 1 or g["scope"] != "diff" \
                or "由本次變更引入，例外不套用（diff 範圍）" not in (g["status_reason"] or ""):
            fails.append(f"diff 範圍：例外路徑上的發現維持 blocking、status_reason 寫明未套用（得到 {g['status']}、{g['status_reason']}）")
        hits = to_findings("gitleaks", [res("vibesec-openai-api-key", "examples/vulnapp/app/main.py")], pol,
                           pol["policy"].for_project(ROOT, scope="full"))
        if not hits or any(f["policy_tier"] != "advisory" or sorted(f.get("exception") or {}) !=
                           ["agent_id", "approved_by", "expires", "path_glob", "reason"] for f in hits):
            fails.append(f"命中例外的發現帶 exception 紀錄（固定 5 欄，finding.schema.json）：{hits}")
        # 接線：derive 把閘門 ID 傳給 report → 只列本閘門忽略的例外（G1 的過期例外不出現在 G2）
        e = D / "env.json"; e.write_text(json.dumps({"env_gitignore_fail": 0}), encoding="utf-8")
        (D / "G2-gitleaks.sarif").write_text(json.dumps(sarif()), encoding="utf-8")
        ignored = ProjectPolicy(pol["policy"], [], [("vibesec.g1.cooldown-violation", "G1 的過期例外"),
                                                    ("vibesec.g2.hardcoded-secret", "G2 的過期例外")], scope="diff")
        why = derive("G2", {"gitleaks": D / "G2-gitleaks.sarif"}, e, pol, ignored)["status_reason"] or ""
        if "忽略的例外：G2 的過期例外" not in why or "G1 的過期例外" in why:
            fails.append(f"G2 只列本閘門忽略的例外（不列 G1 的）：{why}")
        g = run("G2", {"gitleaks": None}, env={"env_gitignore_fail": 1})
        if g["status"] != "incomplete" or g["findings_count"]["advisory"] != 1:
            fails.append("gitleaks 缺席 → incomplete；envcheck 失敗 → advisory 發現")
        # 已提交的 .env：以前與「.gitignore 少規則」壓成同一個 env_gitignore_fail，只記一筆 env-not-ignored、位置寫 .gitignore
        envd = {"env_gitignore_fail": 0, "committed": ["config/.env", ".env.production"], "error": None}
        g2 = run("G2", {"gitleaks": sarif()}, env=envd)
        got = sorted((f["rule_id"], f["location"]) for f in env_findings(envd, pol))
        if got != [("vibesec.g2.env-committed", ".env.production"), ("vibesec.g2.env-committed", "config/.env")] \
                or g2["findings_count"]["blocking"] + g2["findings_count"]["advisory"] != 2:
            fails.append(f"已提交的 .env 應以 vibesec.g2.env-committed 逐檔記錄（得到 {got}）")
        # git 無法列出追蹤檔：不知道有沒有提交 .env → incomplete，不是 pass
        g = run("G2", {"gitleaks": sarif()}, env={"env_gitignore_fail": 0, "committed": [], "error": "git ls-files 失敗"})
        if g["status"] != "incomplete" or "git ls-files 失敗" not in (g["status_reason"] or "") \
                or next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V13.3")["state"] != "untested":
            fails.append(f"envcheck 記 error（git 失敗）→ incomplete、ASVS5-V13.3 untested（得到 {g['status']}）")
        g = run("G3", {"semgrep": sarif()})
        if g["status"] != "incomplete" or "checkov" not in (g["status_reason"] or "") or "trivy" not in (g["status_reason"] or ""):
            fails.append("只提供 semgrep → 其他負責工具缺席 → incomplete（不是 pass）")
        if next(c for c in g["coverage"] if c["control_id"] == "ASVS5-V13.2")["state"] != "untested":
            fails.append("未提供結果檔的工具負責的控制 → untested")
        g = run("G3", {})
        if g["status"] != "incomplete":
            fails.append("沒有任何 --tool → incomplete")
        g = run("G2", {"gitleaks": sarif()}, env={})
        if g["status"] != "incomplete":
            fails.append("envcheck 結果缺 env_gitignore_fail → incomplete")
        g = run("G2", {"gitleaks": sarif()})
        if g["status"] != "incomplete":
            fails.append("G2 未提供 envcheck → incomplete")
    # 政策檔讀不到 → 命令列不推導：G2／G3 incomplete、控制 untested 並寫明未完成原因、沒有任何發現
    from vibesec_policy import POLICY_UNREADABLE, broken_policy_root, mode_policy_root
    from gate_result import tool
    UNREADABLE_TOOLS = [tool(SELF_TOOL, "error")]
    with broken_policy_root() as pr, tempfile.TemporaryDirectory() as d:
        for gate in ("G2", "G3"):
            rc, g = _cli(["--gate", gate], pathlib.Path(d, f"{gate}.json"), policy_root=pr)
            if not g:
                fails.append(f"政策檔讀不到 → {gate} 仍要寫出閘門結果（得到 {rc}、沒有輸出）")
                continue
            if rc != 0 or g["status"] != "incomplete" or POLICY_UNREADABLE + "（" not in (g["status_reason"] or "") \
                    or {c["state"] for c in g["coverage"]} != {"untested"} or g["findings_count"] != {"blocking": 0, "advisory": 0} \
                    or [c["control_id"] for c in g["coverage"]] != list(GATE_CONTROLS[gate]) \
                    or g["tools"] != UNREADABLE_TOOLS or list(schema.iter_errors(g)):
                fails.append(f"政策檔讀不到 → {gate} incomplete、宣告的控制全部 untested、寫明原因、沒有發現、"
                             f"只有 vibesec-sarif-gate 一列 error（得到 {rc}、{g}）")
        # --scope（#163）：只決定閘門結果的 scope；沒給 → diff（PR 只掃本次變更）；nightly 全歷史傳 full
        for args, want in (([], "diff"), (["--scope", "full"], "full"), (["--scope", "diff"], "diff")):
            rc, g = _cli(["--gate", "G2", *args], pathlib.Path(d, "scope.json"), policy_root=pr)
            if rc != 0 or g.get("scope") != want:
                fails.append(f"政策讀不到時 --scope {args or '（未給）'} → scope {want}（得到 {rc}、{g.get('scope')}）")
    # 固定 mode 的政策副本（沒有政策例外）：不依賴 repo 目前的 vibesec.yaml（docs/agents/workflow.md「selftest 的 mode」）
    with mode_policy_root("mode: shadow") as pr, tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        (D / "g.sarif").write_text(json.dumps(sarif()), encoding="utf-8")
        (D / "e.json").write_text(json.dumps({"env_gitignore_fail": False}), encoding="utf-8")
        for args, want in (([], "diff"), (["--scope", "full"], "full")):
            rc, g = _cli(["--gate", "G2", "--tool", f"gitleaks={D / 'g.sarif'}", "--envcheck", str(D / "e.json"), *args],
                         D / "scope.json", policy_root=pr)
            if rc != 0 or g.get("scope") != want or g.get("status") != "pass" or list(schema.iter_errors(g)):
                fails.append(f"--scope {args or '（未給）'} → scope {want}、判定不變（得到 {rc}、{g.get('scope')}、{g.get('status')}）")
        rc, g = _cli(["--gate", "G2", "--scope", "all"], D / "x.json", policy_root=pr)
        if rc != 2 or g:
            fails.append(f"--scope 只接受 diff／full：all → 用法錯誤 exit 2、不寫出結果（得到 {rc}、{g}）")
        # 縮寫的參數不接受（#163）：--sco full 會被 argparse 預設當成 --scope full，繞過 ci_invariants 對 --scope 的檢查
        rc, g = _cli(["--gate", "G2", "--tool", f"gitleaks={D / 'g.sarif'}", "--envcheck", str(D / "e.json"), "--sco", "full"],
                     D / "abbrev.json", policy_root=pr)
        if rc != 2 or g:
            fails.append(f"縮寫的參數（--sco full）→ 用法錯誤 exit 2、不寫出結果（得到 {rc}、{g.get('scope')}）")
    # mode 取自政策（#201）：load_context 記 policy.mode，不再自己讀 ROOT 的 vibesec.yaml（以前缺席時預設 shadow）
    for m in ("enforce", "shadow"):   # ROOT 的 vibesec.yaml 是 shadow：enforce 那一輪才分得出來源
        with mode_policy_root(f"mode: {m}") as pr:
            pol, _ = load_policy(pr, project_root=None)
            if load_context(pol)["mode"] != m:
                fails.append(f"load_context：mode 取自政策（{m}），不讀 ROOT 的 vibesec.yaml（得到 {load_context(pol)['mode']}）")
    fails += _envcheck_verdict_selftest()
    # run_scan（#496）：先刪舊 gate 檔；scan 拋例外 → incomplete、寫明例外類型、未完成；寫不出來 → 不留殘檔
    with tempfile.TemporaryDirectory() as d:
        gp = pathlib.Path(d, "gates/G3.json")
        gp.parent.mkdir()
        gp.write_text(json.dumps({"gate": "G3", "status": "pass"}), encoding="utf-8")
        def boom():
            raise RuntimeError("selftest boom")
        g, crashed = run_scan("G3", gp, boom)
        on_disk = json.loads(gp.read_text(encoding="utf-8")) if gp.is_file() else None
        if not crashed or on_disk != g or g["status"] != "incomplete" or "RuntimeError" not in (g["status_reason"] or "") \
                or list(schema.iter_errors(g)):
            fails.append(f"run_scan：scan 拋例外 → 舊檔被 incomplete 覆寫、寫明例外類型、未完成（得到 {crashed}、{on_disk}）")
        seen = []
        g, crashed = run_scan("G3", gp, lambda: (seen.append(gp.exists()), {"gate": "G3", "status": "pass"})[1])
        if seen != [False] or crashed:
            fails.append(f"run_scan：執行 scan 之前就要刪掉舊 gate 檔（scan 看到的存在狀態 {seen}、未完成 {crashed}）")
        blocker = pathlib.Path(d, "not-a-dir")
        blocker.write_text("x", encoding="utf-8")
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()) as err_out:
            g, crashed = run_scan("G3", blocker / "G3.json", lambda: {"gate": "G3", "status": "pass"})
        if "無法寫入" not in err_out.getvalue() or "也無法刪除" in err_out.getvalue():
            fails.append(f"run_scan：寫不出來要在 stderr 說明；沒有舊檔時不得說舊檔刪不掉（得到 {err_out.getvalue()!r}）")
        if not crashed or (blocker / "G3.json").exists():
            fails.append("run_scan：閘門結果寫不出來 → 未完成、不留檔案")
    return fails


def _envcheck_verdict_selftest() -> list[str]:
    """.env 檢查的阻擋判定只走 gate_verdict（#209；以前 workflow 的 bash 另做一份）：以 CI 同一條鏈
    env_guard.py --json → sarif_gate.py → gate_verdict.py enforce（受信任樹副本，命令列執行）確認
    政策把 env-not-ignored／env-committed 列為 blocking 時，enforce 下 exit 1；advisory 或 shadow 時 exit 0。"""
    import os, subprocess
    from vibesec_policy import tree_copy
    fails = []
    git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
    for mode, tier, want_rc, want_blocking in [("enforce", "blocking", 1, 2), ("enforce", "advisory", 0, 0),
                                                ("shadow", "blocking", 0, 2)]:
        label = f"mode {mode}、env 規則 {tier}"
        with tree_copy(f"mode: {mode}") as tree, tempfile.TemporaryDirectory() as d:
            D = pathlib.Path(d)
            pf = tree / "config/policy/blocking-policy.yaml"
            doc = yaml.safe_load(pf.read_text(encoding="utf-8"))
            env_rules = ("vibesec.g2.env-not-ignored", "vibesec.g2.env-committed")
            for k in ("blocking", "advisory"):
                doc[k] = [r for r in doc.get(k) or [] if r["rule_id"] not in env_rules]
            doc[tier] += [{"rule_id": r, "why": "selftest"} for r in env_rules]
            pf.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
            repo = D / "repo"; repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True, env=git_env)
            (repo / ".env").write_text("X=1\n", encoding="utf-8")   # .gitignore 缺席 + .env 已提交 → 兩條規則各一筆
            subprocess.run(["git", "-C", str(repo), "add", "-f", ".env"], check=True, env=git_env)
            envcheck, sarif_f, g2 = D / "g2-envcheck.json", D / "gitleaks.sarif", D / "g2-gate.json"
            sarif_f.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": []}]}),
                               encoding="utf-8")
            py = lambda *a, **kw: subprocess.run([sys.executable, "-X", "utf8", "-I", *map(str, a)], capture_output=True, text=True, encoding="utf-8",
                                                 timeout=120, **kw)
            envcheck.write_text(py(tree / "scripts/env_guard.py", "--target", repo, "--json").stdout, encoding="utf-8")
            py(tree / "scripts/sarif_gate.py", "--gate", "G2", "--tool", f"gitleaks={sarif_f}", "--envcheck", envcheck, "--out", g2)
            try:
                g = json.loads(g2.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as e:
                fails.append(f".env 檢查的阻擋判定（{label}）：sarif_gate 沒寫出 G2 gate JSON（{type(e).__name__}）"); continue
            v = py(tree / "scripts/gate_verdict.py", "enforce", "--trusted-root", tree, "--gate", f"G2={g2}",
                   "--partial", "selftest：只判定 .env 檢查的 G2")   # 政策列出的 G1 沒傳入時算缺席（#551）
            if g["findings_count"]["blocking"] != want_blocking or v.returncode != want_rc:
                fails.append(f".env 檢查的阻擋判定（{label}）：G2 blocking 應為 {want_blocking}、gate_verdict 應 exit {want_rc}"
                             f"（得到 {g['findings_count']}、exit {v.returncode}）")
    return fails


def main(argv=None, policy_root: pathlib.Path = ROOT) -> int:
    """policy_root：阻擋政策所在的 repo（selftest 指向壞政策檔）。"""
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)   # 縮寫會繞過 --scope 的檢查（#163）
    ap.add_argument("--gate", required=True, choices=sorted(GATE_CONTROLS))
    ap.add_argument("--tool", action="append", default=[], help="<name>=<sarif path>")
    ap.add_argument("--envcheck")
    ap.add_argument("--out", required=True)
    # 工具掃描的範圍：PR 只掃本次變更（diff）；nightly 全歷史傳 full。沒給 → diff：預設較窄的範圍，
    # 不會把只該給全樹掃描的路徑型例外套到 PR 的變更上（#163：diff 範圍的 G2 不套用）
    ap.add_argument("--scope", choices=SCOPES, default="diff")
    ap.add_argument("--target", default=".", help="受驗樹根目錄（供 G3 跨檔 RLS 後處理過濾使用，預設目前工作目錄）")
    a = ap.parse_args(argv)
    tools = {}
    for spec in a.tool:
        name, _, path = spec.partition("=")
        tools[name] = pathlib.Path(path)
    policy, problem = load_policy(policy_root)   # 只建立一次；讀不到 → 不推導，閘門 incomplete
    if problem:
        g = unreadable_gate(a.gate, problem, scope=a.scope)
    else:
        # 命令列只用於本 repo 的 CI：SARIF 來自本 repo 的受驗樹 → 綁定政策所在的 repo（G2／G3 掃其他專案走 g2_secrets／g3_sast）
        g = derive(a.gate, tools, pathlib.Path(a.envcheck) if a.envcheck else None, load_context(policy),
                   policy.for_project(policy.root, scope=a.scope), target_root=pathlib.Path(a.target))
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text(json.dumps(g, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{a.gate} {g['status']}：blocking={g['findings_count']['blocking']} advisory={g['findings_count']['advisory']}"
          + (f"；{g['status_reason']}" if g["status_reason"] else ""))
    # 各工具算未完成的執行通知（#456）：compare_ci 從這裡讀，和 nightly 以同一個 CLI 印出的清單比對
    for name, path in tools.items():
        print("\n".join(sarif_notifications.list_lines(name, path)[0]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
