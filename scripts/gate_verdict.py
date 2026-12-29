#!/usr/bin/env python3
"""VibeSec 閘門判定（gate verdict）：全 repo 唯一一份「閘門狀態怎麼判」的規則（GLOSSARY.md「閘門判定」）。

以前同一條規則（blocking 優先、incomplete ≠ pass）在各閘門與三個 workflow 各寫一份、順序不一致（#120、#121
都是這裡的 bug）。現在各閘門只產出計數、控制覆蓋、未完成原因與待人工裁決，狀態一律由本 module 決定。

公開入口（interface）：
  verdict(*, blocking, coverage, problems=(), awaiting_human=(), not_applicable=None, notes=()) -> (status, status_reason)
      單一閘門的狀態。優先順序：not_applicable（呼叫端宣告）→ blocking > 0 即 fail → 未完成原因或未實測的控制
      → incomplete → 待人工裁決 → pending → pass。不適用與未實測控制並存時為 incomplete；
      coverage 的 pending（待併入）不在此計入（含不適用），交給 finalize。
  merge(gate, *, blocking, advisory, coverage, problems=(), tools=(), notes=()) -> gate
      把子結果（例如 G1 的 SBOM、KEV）併入閘門結果：子結果狀態由 verdict 計算，與原狀態依
      fail > incomplete > pending > pass > not_applicable 取較嚴者；coverage 依 control_id 取代。
  finalize(gate) -> gate
      最終判定：仍待併入（coverage pending）或必要控制缺席（REQUIRED_CONTROLS：G1 由後續步驟併入的控制，G2、G3 由
      sarif_gate 推導的控制，#583）視同未實測；
      不採信閘門自報的 status：coverage 有 untested、或 tools 有 missing／error／timeout → 至少 incomplete（#491）；
      理由文字的去重只影響顯示，不影響判定（#583）；schema 的舊狀態 untested 視為 incomplete。
  is_clean(gate) -> bool
      finalize 後為 pass 或 not_applicable（夜間監測用）。
  enforce(gates, *, mode, incomplete_blocking_gates, report_only=None) -> Decision
      阻擋判定：shadow 或 report_only → 0；enforce 下政策列為「incomplete 也擋」的閘門未完成、或 mode／政策
      讀不到、或閘門因 artifact 完整性失敗（TAMPER_MARK，#598）而 incomplete → 2（優先）；有 blocking（或狀態為 fail）→ 1。Decision 含跳脫後的 Markdown 與 GitHub outputs。
      shadow 下（report_only 除外）以同一套規則另算假設判定（GLOSSARY.md「假設判定」、#334）：Decision 的
      hypothetical 為 {code, block, notes}（其餘情況為 None），Markdown 在判定行後多印「**假設為 enforce**：exit N …」；
      實際退出碼不變。判定行寫實際結果（#336）：只有退出碼不為 0 才寫「阻擋」；實際不擋卻有 errors（設定錯誤，
      例如 blocking-policy 讀不到）時，判定行前另印「⚠ 設定錯誤：…」（CONFIG_ERROR_PREFIX）。
  blackbox_health(gates, *, lab, required_tools, job_result="success") -> [問題]
      staging 黑箱通知：靶場看靶場驗收（fail、有 blocking、必要工具都執行），外部目標看 is_clean。

CLI（workflow 以受信任樹的這支執行；PR head 只提供 gate JSON）：
  python3 scripts/gate_verdict.py enforce --trusted-root _trusted --gate G1=reports/g1-gate.json … \\
      [--mode enforce] [--report-only 理由] [--partial 理由] [--title 標題] [--markdown-out P] [--json-out P] [--github-output P]
      政策列出（incomplete_gate_is_blocking_in_enforce）卻沒有以 --gate 傳入的閘門視為缺席（#551）；只判定部分閘門的呼叫端
      （nightly、staging）以 --partial 寫明理由，這些閘門改列在附註。選項不接受縮寫。
      --gate 的閘門 ID 不分大小寫（g2 視為 G2）；不是 G0–G6、重複、或沒有路徑 → 用法錯誤 exit 2（#583）。
      --json-out：機器可讀的判定（to_json；報告彙整照抄，#318）。--markdown-out 的內容不變。
  python3 scripts/gate_verdict.py blackbox --trusted-root _trusted --gate G5=… --gate G6=… [--lab] \\
      [--job-result success] [--github-output P]
  python3 scripts/gate_verdict.py selftest

輸入不合法（未知狀態、負數計數、缺 control_id、矛盾的 not_applicable）→ ValueError：那是閘門程式的 bug。
PR head 送進來的 gate JSON 由 CLI 先以 schema 驗證，不合法記 incomplete（不拋例外）。
CLI 的退出碼：enforce 為 0（不擋）、1（有 blocking 發現）、2（未完成也擋、設定讀不到、用法錯誤，或未預期的例外：
無法判定，#583；以前例外是 Python 預設的 exit 1，workflow 會解讀成有 blocking 發現）；blackbox 為 0，例外同樣是 2。
"""
from __future__ import annotations
import argparse, copy, json, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from vibesec_mode import MODES, apply_override, read_mode  # noqa: E402  mode 的語意只有一份（#200）；只用標準函式庫

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATUSES = ("pass", "fail", "incomplete", "pending", "not_applicable")
COVERAGE_STATES = ("pass", "fail", "pending", "untested", "not_applicable")
RANK = {"not_applicable": 0, "pass": 1, "pending": 2, "incomplete": 3, "fail": 4}
UNFINISHED_PREFIX = "另有未完成項目："
CONFIG_ERROR_PREFIX = "⚠ 設定錯誤："   # 實際不擋卻有設定錯誤時的 summary 行（#336）
# artifact 遭搶先上傳的訊號（#598）：artifact_guard apply 把「剛好一份同名 artifact，digest 卻核對不過」的閘門記 incomplete，
# 原因前加這個標記。這種情況只有同一個 run 裡別的 job（執行 PR 程式的 repo-validate）搶先上傳同名 artifact 才會出現，
# 所以 _judge 不看 incomplete_gate_is_blocking_in_enforce：帶標記的 incomplete 一律記 2（enforce 與 shadow 的假設判定）。
# 同名多份（重跑單一 job）、artifact 缺席不帶標記，照政策清單處理。標記只會讓判定更嚴（fail-closed）。
TAMPER_MARK = "[artifact 完整性失敗]"
# vibesec.yaml gates.*.tools 的名稱 → gate JSON tools[].name（由 g5_api_probes、g5_zap、g6_gate 寫入）。
# 前綴另存變數：「"api-…": "較長的識別碼字串"」會被 gitleaks generic-api-key 誤判為金鑰（#139；.gitleaksignore 已有前例）
_G5_TOOL = "vibesec-g5-"
TOOL_ALIASES = {
    "api-probes": _G5_TOOL + "api-probes",
    "promptfoo": "promptfoo-eval",
}
# vibesec.yaml 沒列、但靶場驗收一定要執行的工具（LLM10 成本面）
EXTRA_REQUIRED = {"G6": ["vibesec-g6-cost-probe"]}
LAB_GATE_KEYS = {"G5": "g5_dast_api", "G6": "g6_ai_red_team"}
# 最終判定時一定要出現在 coverage 的控制：缺席視同未實測（自報 pass、coverage 卻是空的閘門結果不得通過，#583）。
# G1：由後續步驟併入的控制（g1_sbom.py、g1_kev.py），缺席與待併入相同。
# G2、G3：sarif_gate 推導的控制，須與 sarif_gate.GATE_CONTROLS 的鍵相同（selftest 與 tests/ 比對）；本 module 只用標準函式庫，
# sarif_gate 需要 PyYAML，所以這裡另寫一份，不 import。
REQUIRED_CONTROLS = {"G1": ("VS-G1-SBOM", "ASVS5-V15.2"),
                     "G2": ("ASVS5-V13.3",),
                     "G3": ("ASVS5-V1.2", "ASVS5-V1.1", "ASVS5-V13.2", "ASVS5-V15.1")}
# 必要控制缺席時的說明。G1 的文字沿用既有的（那些控制由後續步驟併入）
MERGED_LATER = ("G1",)
GATE_IDS = ("G0", "G1", "G2", "G3", "G4", "G5", "G6")


# ------------------------------------------------------------------ 輸入檢查（不合法 → ValueError）
def _count(name, v) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValueError(f"{name} 必須是非負整數（得到 {v!r}）")
    return v


def _coverage(coverage) -> list[dict]:
    if not isinstance(coverage, (list, tuple)):
        raise ValueError(f"coverage 必須是清單（得到 {type(coverage).__name__}）")
    for c in coverage:
        if not isinstance(c, dict) or not isinstance(c.get("control_id"), str) or not c["control_id"]:
            raise ValueError(f"coverage 項目缺 control_id：{c!r}")
        if c.get("state") not in COVERAGE_STATES:
            raise ValueError(f"coverage {c['control_id']} 的 state 不合法：{c.get('state')!r}")
    return list(coverage)


def _texts(name, items) -> list[str]:
    if isinstance(items, str) or not isinstance(items, (list, tuple, set, frozenset)):
        raise ValueError(f"{name} 必須是字串清單（得到 {items!r}）")
    out = []
    for x in items:
        if not isinstance(x, str) or not x.strip():
            raise ValueError(f"{name} 的項目必須是非空字串（得到 {x!r}）")
        out.append(x.strip())
    return out


def _dedupe(items) -> list[str]:
    return list(dict.fromkeys(items))


def _untested(coverage) -> list[str]:
    return [f"{c['control_id']} 未實測（{c['reason']}）" if c.get("reason") else f"{c['control_id']} 未實測"
            for c in coverage if c["state"] == "untested"]


# ------------------------------------------------------------------ 單一閘門
def verdict(*, blocking, coverage, problems=(), awaiting_human=(), not_applicable=None, notes=()):
    """單一閘門的 (status, status_reason)。notes 只附在理由末尾（例如「外部專案的例外未套用」），不影響狀態。"""
    blocking = _count("blocking", blocking)
    coverage = _coverage(coverage)
    problems, awaiting, notes = _texts("problems", problems), _texts("awaiting_human", awaiting_human), _texts("notes", notes)
    if not_applicable is not None:
        if not isinstance(not_applicable, str) or not not_applicable.strip():
            raise ValueError("not_applicable 必須附理由（schema：not_applicable 時 status_reason 必填）")
        if blocking or problems or awaiting:
            raise ValueError("not_applicable 不得同時有 blocking 發現、未完成原因或待人工裁決（矛盾的輸入）")
        # 待併入（pending）與非不適用路徑一樣交給 finalize：在這裡判 incomplete，merge 取較嚴者就再也回不來
        unfinished = _untested(coverage)
        status = "incomplete" if unfinished else "not_applicable"
        return status, "；".join(_dedupe([not_applicable.strip(), *unfinished, *notes]))
    unfinished = _dedupe(problems + _untested(coverage))
    waiting = [f"待人工裁決：{a}" for a in _dedupe(awaiting)]
    if blocking:
        parts = ([UNFINISHED_PREFIX + "；".join(unfinished)] if unfinished else []) + waiting + notes
        return "fail", "；".join(_dedupe(parts)) or None
    if unfinished:
        return "incomplete", "；".join(_dedupe(unfinished + waiting + notes))
    if waiting:
        return "pending", "；".join(_dedupe(waiting + notes))
    return "pass", "；".join(_dedupe(notes)) or None


def _status_of(gate) -> str:
    st = gate.get("status")
    if st == "untested":          # schema 的舊值：沒有證據顯示跑完 → incomplete
        return "incomplete"
    if st not in STATUSES:
        raise ValueError(f"閘門狀態不合法：{st!r}")
    return st


def _combine(parts, final) -> str | None:
    """依最終狀態組合多段理由：最終為 fail 時，非 fail 段的理由冠上「另有未完成項目：」。"""
    out = []
    for st, reason in parts:
        if not reason:
            continue
        if final == "fail" and st != "fail" and not reason.startswith(UNFINISHED_PREFIX):
            reason = UNFINISHED_PREFIX + reason
        out.append(reason)
    return "；".join(_dedupe(out)) or None


def merge(gate, *, blocking, advisory, coverage, problems=(), tools=(), notes=()):
    """把子結果併入閘門結果，回傳新的 dict（不修改 gate）。notes 與 verdict 相同：只附在理由，不影響狀態。"""
    advisory = _count("advisory", advisory)
    sub_status, sub_reason = verdict(blocking=blocking, coverage=coverage, problems=problems, notes=notes)
    g = copy.deepcopy(gate)
    base = _status_of(g)
    final = max(base, sub_status, key=RANK.__getitem__)
    g["status"], g["status_reason"] = final, _combine([(base, g.get("status_reason")), (sub_status, sub_reason)], final)
    sub_ids = {c["control_id"] for c in coverage}
    g["coverage"] = [c for c in g.get("coverage") or [] if c.get("control_id") not in sub_ids] + copy.deepcopy(list(coverage))
    fc = g.setdefault("findings_count", {"blocking": 0, "advisory": 0})
    fc["blocking"] = int(fc.get("blocking") or 0) + blocking
    fc["advisory"] = int(fc.get("advisory") or 0) + advisory
    g["tools"] = list(g.get("tools") or []) + copy.deepcopy(list(tools))
    return g


def finalize(gate):
    """最終判定，回傳新的 dict：仍待併入的控制視同未實測；不採信自報的 status，未實測的控制或沒有跑完的工具
    → 至少 incomplete（GLOSSARY.md「最終判定」、#491）。"""
    g = copy.deepcopy(gate)
    base = _status_of(g)
    cov = _coverage(g.get("coverage") or [])
    # 控制的 reason 已寫在閘門理由裡（例如 G4 的「LLM 審查未在 CI 執行」同時是未完成原因）就不再重複附上
    had = g.get("status_reason") or ""
    pend = [f"{c['control_id']} 待併入、視同未實測" + (f"（{c['reason']}）" if c.get("reason") and c["reason"] not in had else "")
            for c in cov if c["state"] == "pending"]
    have = {c["control_id"] for c in cov}
    absent = "缺席（應由後續步驟併入）" if g.get("gate") in MERGED_LATER else "缺席（閘門結果沒有這個必要控制）"
    # 必要控制缺席不適用於自報 not_applicable 的閘門（例如停用的閘門沒有 coverage，#583）；它的待併入、未實測控制與
    # 沒跑完的工具仍照算（#567）
    if base != "not_applicable":
        pend += [f"{cid} {absent}、視同未實測" for cid in REQUIRED_CONTROLS.get(g.get("gate"), ()) if cid not in have]
    # 不採信自報的 status（#491）：自報 pass／pending，卻有未實測的控制、或有工具沒有跑完（missing／error／timeout；
    # G4 的審查 provider 也一樣）→ 至少 incomplete。已是 incomplete／fail 的閘門狀態不變，理由維持閘門自己寫的
    unfinished = False
    if RANK[base] < RANK["incomplete"]:
        untested = _untested(cov)
        not_ran = [f"{t.get('name')} {t.get('state')}（工具沒有跑完，視同未實測）" for t in g.get("tools") or []
                   if isinstance(t, dict) and t.get("state") != "ran"]
        # 判定看的是「有沒有」未實測的控制或沒跑完的工具；理由裡已經寫過的那一句不重複附上，只是顯示上的去重（#583：
        # 以前去重後的清單同時拿來判定，status_reason 剛好含「<控制> 未實測」的自報 pass 就整筆被濾掉、維持 pass）
        unfinished = bool(untested or not_ran)
        pend += [u for u in untested if u not in had] + not_ran
    # 自報 not_applicable 也一樣（#567）：宣告不適用卻有待併入、未實測的控制或沒跑完的工具 → incomplete
    # 自報 pass／not_applicable 卻有 blocking 計數（#551）：與 blocks_by_count 一致，至少 fail。pending 帶 blocking 是
    # 「待裁決的 blocking 發現」（GLOSSARY.md），維持 pending；incomplete／fail 本來就不乾淨
    nb = (g.get("findings_count") or {}).get("blocking")
    contradict = base in ("pass", "not_applicable") and isinstance(nb, int) and nb > 0
    if contradict:
        pend.insert(0, f"自報 {base} 卻有 blocking {nb}，視為 fail")
    if not (pend or unfinished):
        return g
    final = max(base, "fail" if contradict else "incomplete", key=RANK.__getitem__)
    g["status"] = final
    if pend:
        g["status_reason"] = _combine([(base, g.get("status_reason")), ("incomplete", "；".join(pend))], final)
    return g


def is_clean(gate) -> bool:
    return finalize(gate)["status"] in ("pass", "not_applicable")


# ------------------------------------------------------------------ 多閘門：阻擋判定與黑箱健康
class Invalid:
    """PR head 送來、無法採信的 gate JSON（缺席、無法解析、不符 schema）；blocking 為檔案自稱的值，只會更嚴。"""
    def __init__(self, reason: str, blocking: int | None = None):
        self.reason, self.blocking = reason, blocking


_MD = re.compile(r"([\\`*_\[\]()<>!|#~])")


def _cell(v) -> str:
    """受測方字串（檔名、紀錄內容）跳脫 Markdown 控制字元與 @，避免破壞表格或插入連結。"""
    return _MD.sub(r"\\\1", str(v if v is not None else "").replace("\n", " ")).replace("@", "＠")


def blocks_by_count(status: str, blocking) -> bool:
    """enforce 下依計數阻擋的規則（只有這一份；G4 審查 gate 的退出碼也用它，#214）：閘門 fail，或 findings_count 有 blocking
    （含待裁決的 blocking 發現，GLOSSARY.md）。自稱 fail 卻沒有 blocking 計數是矛盾的輸入，取較嚴者。
    「未完成的閘門也擋」由 incomplete_gate_is_blocking_in_enforce 另外決定，不在這裡。"""
    return status == "fail" or (blocking or 0) > 0


def _row(gid, g) -> dict:
    if g is None:
        return {"gate": gid, "status": "incomplete", "label": "missing", "blocking": None, "advisory": None,
                "reason": "沒有產出閘門結果（incomplete ≠ pass）", "tools_ran": set(), "valid": False}
    if isinstance(g, Invalid):
        return {"gate": gid, "status": "incomplete", "label": "invalid", "blocking": g.blocking, "advisory": None,
                "reason": g.reason, "tools_ran": set(), "valid": False}
    f = finalize(g)
    fc = f.get("findings_count") or {}
    return {"gate": gid, "status": f["status"], "label": f["status"], "blocking": fc.get("blocking"),
            "advisory": fc.get("advisory"), "reason": f.get("status_reason") or "",
            # 待裁決的 blocking 發現（GLOSSARY.md）：pending 卻有 blocking 計數。只影響 summary 的標示
            "awaiting_blocking": f["status"] == "pending" and (fc.get("blocking") or 0) > 0,
            "tools_ran": {t.get("name") for t in f.get("tools") or [] if t.get("state") == "ran"}, "valid": True}


def with_policy_gates(gates, incomplete_blocking_gates, *, partial=None, report_only=None):
    """CLI 的閘門清單補上政策列出、卻沒有以 --gate 傳入的閘門（缺席，#551）→ (gates, notes)。以前只判定有傳入的閘門：
    政策日後在 incomplete_gate_is_blocking_in_enforce 加入閘門、呼叫端卻沒傳，收緊會悄悄不生效。
    只判定部分閘門的呼叫端（nightly 的 G3／G4 全量、staging 的 G5／G6）以 partial（理由）明示，這些閘門改列在附註；
    report_only（只報告、不判定）與政策讀不到（None：傳入的未完成閘門一律擋）時不補。"""
    gates = dict(gates)
    absent = sorted(set(incomplete_blocking_gates or ()) - set(gates)) if not report_only else []
    if absent and partial:
        return gates, [f"本次只判定 {'、'.join(gates) or '（無）'}（{partial}）；政策列出的 {'、'.join(absent)} 不在本次範圍"]
    for gid in absent:
        gates[gid] = None
    return gates, []


def enforce(gates, *, mode, incomplete_blocking_gates, report_only=None, title="VibeSec 閘門狀態", errors=(), notes=(),
            hypothetical_in_report_only: bool = False):
    """阻擋判定。gates：{閘門 ID: gate dict | Invalid | None（缺席）}；mode 為 None 表示讀不到（視同 enforce）；
    incomplete_blocking_gates 為 None 表示政策讀不到（未完成的閘門一律擋）。notes：附註（例如忽略的 --mode 降級），不影響判定。
    只判定傳入的閘門；CLI 先以 with_policy_gates 補上政策列出卻沒傳入的閘門（#551）。"""
    errors = list(errors)
    if mode not in MODES:
        errors.append(f"mode 無法取得（{mode!r}），視同 enforce")
        mode = "enforce"
    if incomplete_blocking_gates is None:
        errors.append("blocking-policy 無法讀取：未完成的閘門一律視為阻擋")
    rows = [_row(gid, g) for gid, g in gates.items()]
    # 顯示用的狀態：pending 卻有 blocking 計數＝有待裁決的 blocking 發現（GLOSSARY.md）。label 與 outputs 不變
    shown = {r["gate"]: (f"`{r['label']}`（blocking {r['blocking']}，待裁決）" if r.get("awaiting_blocking") else f"`{r['label']}`")
             for r in rows}
    block, notes = [], list(notes)
    code, hypo = 0, None
    if not report_only:
        judged = _judge(rows, incomplete_blocking_gates, errors)
        if mode == "enforce":
            code, block = judged["code"], judged["block"]
            notes += judged["notes"]
        else:   # 假設判定（#334、GLOSSARY.md）：shadow 下同一套規則再算一次，只報告，不影響退出碼
            hypo = judged
    elif hypothetical_in_report_only:   # nightly 報告 job（#350）：不阻擋，但仍以 enforce 規則算出假設判定
        hypo = _judge(rows, incomplete_blocking_gates, errors)
    md = [f"# {title}", "", f"模式：`{mode}`" + (f"（{report_only}）" if report_only else ""), "",
          "| 閘門 | 狀態 | blocking | advisory | 說明 |", "|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['gate']} | {shown[r['gate']]} | {'-' if r['blocking'] is None else r['blocking']} | "
                  f"{'-' if r['advisory'] is None else r['advisory']} | {_cell(r['reason'])} |")
    md += ["", "> incomplete ≠ pass：工具缺席／逾時／API 失敗的閘門不視為通過。", ""]
    # 判定行寫實際結果（#336）：enforce 下有阻擋原因或 errors 時 code 必不為 0，與以前相同；
    # 實際不擋（shadow、靶場只報告）時 errors（設定錯誤：shadow 下是政策讀不到，靶場只報告時也可能是 mode 讀不到或 --mode 不合法）
    # 改印設定錯誤警告，不讓它看起來像正常通過（規則 2）
    # 判定行的理由（跳脫前的原文）：Markdown 與 --json-out 共用同一段文字（#318）
    if code:
        reason = "；".join(errors + block)
        md.append("**判定：阻擋** — " + _cell(reason))
    else:
        if errors:
            md.append(CONFIG_ERROR_PREFIX + _cell("；".join(errors)))
        why = "shadow 只報告" if mode == "shadow" else (report_only or "沒有 blocking 發現")
        reason = "；".join([why] + notes)
        md.append(f"**判定：不阻擋**（{_cell(why)}）" + ("；" + _cell("；".join(notes)) if notes else ""))
    hypo_reason = None
    if hypo:
        head = f"**假設為 enforce**：exit {hypo['code']}"
        if hypo["code"]:
            hypo_reason = "；".join(errors + hypo["block"])
            md.append(f"{head} — " + _cell(hypo_reason))
        else:
            hypo_reason = "；".join(["沒有 blocking 發現"] + hypo["notes"])
            md.append(f"{head}（" + _cell(hypo_reason) + "）")
    outputs = {}
    for r in rows:
        k = r["gate"].lower()
        outputs[f"{k}_status"] = r["label"]
        outputs[f"{k}_blocking"] = "" if r["blocking"] is None else str(r["blocking"])
    return {"code": code, "mode": mode, "rows": rows, "block": block, "notes": notes, "errors": errors,
            "hypothetical": hypo, "reason": reason, "hypothetical_reason": hypo_reason,
            "report_only": report_only or None, "markdown": "\n".join(md), "outputs": outputs}


def to_json(d: dict) -> dict:
    """enforce 的機器可讀判定（--json-out，#318）：報告彙整照抄，不自己判定。
    gates：每個閘門的狀態、status_reason（沒有則 null）、blocking／advisory（缺席或無法解析則 null）；
    exit_code 與 reason 是實際判定；hypothetical 是 shadow 下的假設判定（其餘情況為 null）。"""
    return {"mode": d["mode"], "report_only": d["report_only"],
            "gates": [{"gate": r["gate"], "status": r["status"], "status_reason": r["reason"] or None,
                       "blocking": r["blocking"], "advisory": r["advisory"]} for r in d["rows"]],
            "exit_code": d["code"], "reason": d["reason"],
            "hypothetical": ({"exit_code": d["hypothetical"]["code"], "reason": d["hypothetical_reason"]}
                             if d["hypothetical"] else None),
            "errors": list(d["errors"]), "notes": list(d["notes"])}


def _judge(rows, incomplete_blocking_gates, errors) -> dict:
    """enforce 的判定規則（只有這一份；enforce 與 shadow 的假設判定共用）：2 優先於 1。
    原因帶 TAMPER_MARK 的 incomplete 閘門不看 incomplete_blocking_gates，一律記 2（#598）。
    回傳 {"code", "block"（阻擋原因）, "notes"（依政策只報告的閘門）}；errors（mode／政策讀不到）→ 2。"""
    block, notes, code = [], [], 0
    for r in rows:
        b = r["blocking"] or 0
        waiting = "，待裁決" if r.get("awaiting_blocking") else ""
        if blocks_by_count(r["status"], b):
            block.append(f"{r['gate']} {r['label']}（blocking {b}{waiting}）"); code = code or 1
        if r["status"] in ("incomplete", "pending"):
            if r["status"] == "incomplete" and TAMPER_MARK in (r.get("reason") or ""):
                block.append(f"{r['gate']} {r['label']}（artifact 完整性失敗：不看政策清單，enforce 下一律擋，#598）"); code = 2
            elif incomplete_blocking_gates is None or r["gate"] in incomplete_blocking_gates:
                block.append(f"{r['gate']} {r['label']}（政策：enforce 下未完成也擋）"); code = 2
            elif not waiting:   # 待裁決的 blocking 已依計數擋下，不再附「只報告」（看起來會像矛盾）
                notes.append(f"{r['gate']} {r['label']} 依政策只報告（不在 incomplete_gate_is_blocking_in_enforce）")
    if errors:
        code = 2
    return {"code": code, "block": block, "notes": notes}


def required_tools(cfg: dict) -> dict[str, list[str]]:
    """受信任 vibesec.yaml 的 G5／G6 tools 對應到 gate JSON 的工具名稱，加上一定要執行的工具。"""
    gates = (cfg or {}).get("gates") if isinstance(cfg, dict) else None
    out = {}
    for gid, key in LAB_GATE_KEYS.items():
        tools = ((gates or {}).get(key) or {}).get("tools") if isinstance(gates, dict) and isinstance(gates.get(key) or {}, dict) else None
        # 清單缺席或不是清單 → 不給這個閘門（blackbox_health 回報「無法取得必要工具清單」）。以前只剩 EXTRA_REQUIRED，
        # G6 只要求成本探針就算驗收通過（#551）
        if not isinstance(tools, list) or not tools:
            continue
        names = [TOOL_ALIASES.get(str(t), str(t)) for t in tools]
        out[gid] = list(dict.fromkeys(names + EXTRA_REQUIRED.get(gid, [])))
    return out


def blackbox_health(gates, *, lab, required_tools, job_result="success") -> list[str]:
    """staging 黑箱是否需要通知（GLOSSARY.md「黑箱健康」）。回傳問題清單；空清單＝健康。"""
    problems = []
    if job_result != "success":
        problems.append(f"blackbox job 結果為 `{job_result or 'unknown'}`")
    for gid, g in gates.items():
        r = _row(gid, g)
        if r["label"] in ("missing", "invalid"):
            problems.append(f"{gid} {r['reason']}")
            continue
        if lab:
            if r["status"] != "fail" or not (r["blocking"] or 0) > 0:
                problems.append(f"{gid} 在靶場上預期 `fail` 且有 blocking，實際為 `{r['status']}`"
                                f"（blocking {r['blocking']}）：偵測能力可能退步")
            need = (required_tools or {}).get(gid)
            if not need:
                problems.append(f"{gid} 無法從受信任的 vibesec.yaml 取得必要工具清單")
            else:
                miss = [t for t in need if t not in r["tools_ran"]]
                if miss:
                    problems.append(f"{gid} 必要工具未執行（{', '.join(miss)}）：找到漏洞也不算驗收通過")
        elif r["status"] not in ("pass", "not_applicable"):
            problems.append(f"{gid} 為 `{r['status']}`（blocking {r['blocking']}）")
    return problems


# ------------------------------------------------------------------ CLI：讀檔、schema 驗證、受信任設定
def gate_specs(specs) -> list[str]:
    """--gate 的值正規化成 ["G1=path"…]：閘門 ID 去掉前後空白、轉大寫。ID 不是 G0–G6、重複（含只有大小寫不同）、
    沒有「=」或沒有路徑 → ValueError（用法錯誤）。以前不檢查（#583）：`--gate g2=…` 被當成名叫 g2 的另一個閘門，
    gate 欄位對不上而記 incomplete，卻不在 incomplete_gate_is_blocking_in_enforce（裡面是 G2）→ enforce 下 exit 0。"""
    out, seen = [], set()
    for spec in specs:
        gid, eq, path = str(spec).partition("=")
        gid = gid.strip().upper()
        if not eq or not path:
            raise ValueError(f"--gate {spec!r}：格式是 G<N>=<路徑>")
        if gid not in GATE_IDS:
            raise ValueError(f"--gate {spec!r}：閘門 ID 必須是 {GATE_IDS[0]}–{GATE_IDS[-1]}")
        if gid in seen:
            raise ValueError(f"--gate {gid} 指定了兩次")
        seen.add(gid)
        out.append(f"{gid}={path}")
    return out


def _load_gates(specs, trusted_root: pathlib.Path):
    """--gate G1=path → {G1: dict | Invalid | None}。不合法一律 Invalid（不拋例外）。specs 的閘門 ID 由呼叫端先驗證（gate_specs）。"""
    try:
        from jsonschema import Draft202012Validator
        validator = Draft202012Validator(json.loads((trusted_root / "schemas/gate-result.schema.json").read_text(encoding="utf-8")))
    except Exception as e:
        validator, why = None, f"gate schema 無法載入（{type(e).__name__}），視為 incomplete"
    gates = {}
    for spec in specs:
        gid, _, path = spec.partition("=")
        p = pathlib.Path(path)
        if not p.is_file():
            gates[gid] = None; continue
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            gates[gid] = Invalid(f"gate 結果無法解析（{type(e).__name__}），視為 incomplete"); continue
        claimed = None
        if isinstance(raw, dict):
            b = (raw.get("findings_count") or {}).get("blocking") if isinstance(raw.get("findings_count"), dict) else None
            claimed = b if isinstance(b, int) and not isinstance(b, bool) and b > 0 else None
        if validator is None:
            gates[gid] = Invalid(why, claimed); continue
        errs = sorted(validator.iter_errors(raw), key=lambda e: list(e.absolute_path)) if isinstance(raw, dict) else []
        if not isinstance(raw, dict):
            gates[gid] = Invalid("gate 結果不是 JSON 物件，視為 incomplete")
        elif errs:
            where = "/".join(str(x) for x in errs[0].absolute_path) or "(root)"
            gates[gid] = Invalid(f"gate 結果不符合 schema（{where}：{errs[0].message[:120]}），視為 incomplete", claimed)
        elif raw.get("gate") != gid:
            gates[gid] = Invalid(f"gate 欄位為 {raw.get('gate')!r}，預期 {gid}，視為 incomplete", claimed)
        else:
            try:
                finalize(raw); gates[gid] = raw
            except ValueError as e:
                gates[gid] = Invalid(f"gate 結果無法判定（{e}），視為 incomplete", claimed)
    return gates


def _read_settings(trusted_root: pathlib.Path, requested_mode):
    """(mode, incomplete_blocking_gates, cfg, errors, notes)。mode 與「--mode 只能把 shadow 升為 enforce」都由
    vibesec_policy.load_policy 決定（#200：以前這裡自己讀 mode、自己寫升級規則）。
    - 政策讀不到（含 mode 缺席或不合法）→ incomplete_blocking_gates None（未完成的閘門一律擋）、記為錯誤；mode 仍以同一份
      read_mode／apply_override 單獨讀出（政策檔壞掉不等於 mode 不明：shadow 下維持只報告，與 #200 之前相同）。
    - --mode 不合法 → 記為「mode 覆寫值不合法」（操作者的錯誤，不是政策讀不到）；政策照常讀取。
    mode 讀不到或 --mode 不合法 → None（enforce() 視同 enforce）。cfg 是 vibesec.yaml 的內容，只給 blackbox 的 required_tools 用。"""
    errors, notes, cfg, text = [], [], None, None
    try:
        text = (trusted_root / "vibesec.yaml").read_text(encoding="utf-8")
        import yaml
        cfg = yaml.safe_load(text) or {}
    except Exception as e:
        errors.append(f"受信任的 vibesec.yaml 無法讀取（{type(e).__name__}）")
    override_ok = True
    try:   # --mode 打錯是操作者的錯誤，不是政策讀不到：先用同一份 apply_override 驗證，記成覆寫值不合法、mode 視同 enforce
        apply_override("shadow", requested_mode)
    except ValueError as e:
        errors.append(str(e))
        override_ok, requested_mode = False, None
    try:
        sys.path.insert(0, str(trusted_root / "scripts"))
        from vibesec_policy import load_policy
        policy, problem = load_policy(trusted_root, project_root=None, mode_override=requested_mode)
    except Exception as e:
        policy, problem = None, f"blocking-policy 無法讀取（{type(e).__name__}）"
    if problem:
        errors.append(problem)
        mode = None
        if text is not None and override_ok:
            config_mode, mode_problem = read_mode(text)
            if mode_problem is None:
                mode, note = apply_override(config_mode, requested_mode)
                notes += [note] if note else []
        return mode, None, cfg, errors, notes
    if policy.mode_note:
        notes.append(policy.mode_note)
    return policy.mode if override_ok else None, set(policy.incomplete_blocking_gates), cfg, errors, notes


def _write_outputs(path, pairs: dict):
    if path:
        with open(path, "a", encoding="utf-8") as f:
            for k, v in pairs.items():
                f.write(f"{k}={v}\n")


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="VibeSec 閘門判定")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("enforce", "blackbox"):
        p = sub.add_parser(name, allow_abbrev=False)   # 不接受縮寫（--part 不是 --partial），ci_invariants 才比對得到
        p.add_argument("--trusted-root", required=True, type=pathlib.Path)
        p.add_argument("--gate", action="append", default=[], required=True, help="G1=reports/g1-gate.json")
        p.add_argument("--github-output")
    e = sub.choices["enforce"]
    e.add_argument("--mode"); e.add_argument("--report-only"); e.add_argument("--title", default="VibeSec 閘門狀態")
    e.add_argument("--hypothetical", action="store_true", help="搭配 --report-only：另算假設為 enforce 的判定（#350）")
    e.add_argument("--markdown-out"); e.add_argument("--json-out")
    e.add_argument("--partial", help="只判定傳入的閘門（理由）；沒給時，政策列出卻沒傳入的閘門視為缺席（#551）")
    b = sub.choices["blackbox"]
    b.add_argument("--lab", action="store_true"); b.add_argument("--job-result", default="success")
    a = ap.parse_args(argv)
    try:
        a.gate = gate_specs(a.gate)
    except ValueError as e:
        ap.error(str(e))   # 用法錯誤：exit 2
    # 未預期的例外 → exit 2（無法判定，#583）。Python 預設以 exit 1 結束，而 1 在這裡的意思是「有 blocking 發現」：
    # workflow 會把程式錯誤解讀成發現。規則 2：拿不到判定就是無法判定，不借用別的退出碼
    try:
        return _run(a)
    except Exception as e:   # noqa: BLE001
        print(f"gate_verdict：未預期的錯誤（{type(e).__name__}：{e}），無法判定（exit 2；不是「有 blocking 發現」）", file=sys.stderr)
        return 2


def _run(a) -> int:
    """main 的判定部分（參數已解析、--gate 已驗證）。"""
    gates = _load_gates(a.gate, a.trusted_root)
    if a.cmd == "enforce":
        mode, inc, _, errs, notes = _read_settings(a.trusted_root, a.mode)
        if a.partial is not None and not a.partial.strip():
            raise ValueError("--partial 要寫明理由")
        gates, scope_notes = with_policy_gates(gates, inc, partial=a.partial, report_only=a.report_only)
        d = enforce(gates, mode=mode, incomplete_blocking_gates=inc, report_only=a.report_only, title=a.title, errors=errs,
                    notes=list(notes) + scope_notes, hypothetical_in_report_only=a.hypothetical)
        print(d["markdown"])
        if a.markdown_out:
            pathlib.Path(a.markdown_out).write_text(d["markdown"] + "\n", encoding="utf-8")
        if a.json_out:
            pathlib.Path(a.json_out).write_text(json.dumps(to_json(d), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        _write_outputs(a.github_output, d["outputs"])
        return d["code"]
    _, _, cfg, errs, _ = _read_settings(a.trusted_root, None)
    problems = blackbox_health(gates, lab=a.lab, required_tools=required_tools(cfg) if a.lab else None,
                               job_result=a.job_result)
    # 受信任的設定讀不到 → 黑箱不健康（#551：以前丟掉 errors，靶場驗收照樣可能通過）
    problems += [f"受信任設定讀不到，無法確認黑箱閘門的判定依據：{e}" for e in errs]
    print(json.dumps(problems, ensure_ascii=False, indent=1))
    _write_outputs(a.github_output, {"blackbox_problems": json.dumps(problems, ensure_ascii=False)})
    return 0


# ------------------------------------------------------------------ selftest：真值表（interface 即測試面）
def selftest() -> list[str]:
    import tempfile
    fails: list[str] = []
    ok = lambda cid: {"control_id": cid, "state": "pass", "reason": None}
    unt = lambda cid, why=None: {"control_id": cid, "state": "untested", "reason": why}
    pend = lambda cid: {"control_id": cid, "state": "pending", "reason": None}

    # verdict 真值表：(blocking, coverage, problems, awaiting, not_applicable) → status
    table = [
        ("全部通過", 0, [ok("A")], [], [], None, "pass"),
        ("沒有控制也沒有問題", 0, [], [], [], None, "pass"),
        ("有 blocking", 2, [ok("A")], [], [], None, "fail"),
        ("blocking 優先於未完成原因（#121 前 G1 記 incomplete）", 1, [ok("A")], ["registry 逾時"], [], None, "fail"),
        ("blocking 優先於未實測", 1, [unt("A")], [], [], None, "fail"),
        ("blocking 優先於待人工裁決", 1, [ok("A")], [], ["F1 意見分歧"], None, "fail"),
        ("只有未完成原因", 0, [ok("A")], ["缺 token"], [], None, "incomplete"),
        ("只有未實測的控制", 0, [unt("A", "工具缺席")], [], [], None, "incomplete"),
        ("incomplete 優先於 pending", 0, [unt("A")], [], ["F1"], None, "incomplete"),
        ("只有待人工裁決", 0, [ok("A")], [], ["F1"], None, "pending"),
        ("coverage pending 不在 verdict 計入（交給 finalize）", 0, [pend("SBOM")], [], [], None, "pass"),
        ("advisory 的 coverage fail 不是閘門 fail", 0, [{"control_id": "A", "state": "fail", "reason": None}], [], [], None, "pass"),
        ("呼叫端宣告不適用", 0, [], [], [], "contains_llm: false", "not_applicable"),
        ("宣告不適用但控制未實測", 0, [unt("A")], [], [], "不適用", "incomplete"),
        ("宣告不適用但控制待併入（交給 finalize）", 0, [pend("A")], [], [], "不適用", "not_applicable"),
    ]
    for label, b, cov, probs, wait, na, want in table:
        try:
            st, why = verdict(blocking=b, coverage=cov, problems=probs, awaiting_human=wait, not_applicable=na)
        except ValueError as e:
            fails.append(f"verdict「{label}」不應拋例外：{e}"); continue
        if st != want:
            fails.append(f"verdict「{label}」應為 {want}（得到 {st}）")
        elif st == "incomplete" and not why:
            fails.append(f"verdict「{label}」incomplete 須說明原因")
    st, why = verdict(blocking=1, coverage=[unt("A", "x")], problems=["p"], awaiting_human=["F1"], notes=["n"])
    if why != f"{UNFINISHED_PREFIX}p；A 未實測（x）；待人工裁決：F1；n":
        fails.append(f"status_reason 順序應為 problems → 未實測 → 待人工裁決 → notes（得到 {why!r}）")
    st, why = verdict(blocking=0, coverage=[], problems=["p", "p"], notes=["n"])
    if (st, why) != ("incomplete", "p；n"):
        fails.append(f"status_reason 應去重並保留 notes（得到 {(st, why)!r}）")
    if verdict(blocking=0, coverage=[], notes=["例外未套用"]) != ("pass", "例外未套用"):
        fails.append("notes 不影響狀態，只附在理由")
    for label, kw in [("blocking 為負", dict(blocking=-1, coverage=[])),
                      ("blocking 為布林", dict(blocking=True, coverage=[])),
                      ("coverage 未知 state", dict(blocking=0, coverage=[{"control_id": "A", "state": "skipped"}])),
                      ("coverage 缺 control_id", dict(blocking=0, coverage=[{"state": "pass"}])),
                      ("problems 不是清單", dict(blocking=0, coverage=[], problems="p")),
                      ("problems 有空字串", dict(blocking=0, coverage=[], problems=[""])),
                      ("not_applicable 沒有理由", dict(blocking=0, coverage=[], not_applicable=" ")),
                      ("not_applicable 卻有 blocking", dict(blocking=1, coverage=[], not_applicable="x")),
                      ("not_applicable 卻有未完成原因", dict(blocking=0, coverage=[], problems=["p"], not_applicable="x"))]:
        try:
            verdict(**kw); fails.append(f"verdict「{label}」應拋 ValueError")
        except ValueError:
            pass

    # merge：子結果依排序取較嚴者；coverage 依 control_id 取代；計數相加；理由組合
    base = {"gate": "G0", "status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 2},
            "coverage": [ok("SLOP"), pend("SBOM")], "tools": [{"name": "slop", "state": "ran"}]}
    for label, g0, kw, want in [
        ("pass + 子結果 pass", base, dict(blocking=0, advisory=0, coverage=[ok("SBOM")]), "pass"),
        ("pass + 子結果有 blocking", base, dict(blocking=1, advisory=0, coverage=[ok("SBOM")]), "fail"),
        ("pass + 子結果未實測", base, dict(blocking=0, advisory=0, coverage=[unt("SBOM", "缺 syft")]), "incomplete"),
        ("incomplete + 子結果有 blocking（blocking 優先）", {**base, "status": "incomplete", "status_reason": "registry 逾時"},
         dict(blocking=1, advisory=0, coverage=[ok("KEV")]), "fail"),
        ("fail + 子結果未實測（不降級）", {**base, "status": "fail"}, dict(blocking=0, advisory=0, coverage=[unt("KEV")]), "fail"),
        ("pending + 子結果未實測（incomplete 優先）", {**base, "status": "pending", "status_reason": "待人工裁決：F1"},
         dict(blocking=0, advisory=0, coverage=[unt("KEV")]), "incomplete"),
        ("舊狀態 untested 視為 incomplete", {**base, "status": "untested"}, dict(blocking=0, advisory=0, coverage=[]), "incomplete"),
    ]:
        m = merge(g0, **kw)
        if m["status"] != want:
            fails.append(f"merge「{label}」應為 {want}（得到 {m['status']}）")
    m = merge({**base, "status": "incomplete", "status_reason": "registry 逾時"}, blocking=1, advisory=3,
              coverage=[ok("SBOM"), ok("KEV")], tools=[{"name": "grype", "state": "ran"}])
    if m["findings_count"] != {"blocking": 1, "advisory": 5} or [c["control_id"] for c in m["coverage"]] != ["SLOP", "SBOM", "KEV"] \
            or [t["name"] for t in m["tools"]] != ["slop", "grype"] or m["status_reason"] != UNFINISHED_PREFIX + "registry 逾時":
        fails.append(f"merge 應相加計數、依 control_id 取代 coverage、附加 tools、fail 時冠上未完成前綴（得到 {m}）")
    if base["status"] != "pass" or len(base["coverage"]) != 2:
        fails.append("merge 不得修改傳入的 gate")

    # finalize／is_clean：仍待併入 → incomplete；not_applicable 不變
    if finalize(base)["status"] != "incomplete" or "SBOM 待併入" not in (finalize(base)["status_reason"] or ""):
        fails.append("finalize：coverage 仍待併入 → incomplete 並說明")
    if finalize({**base, "status": "fail", "status_reason": "x"})["status_reason"] != f"x；{UNFINISHED_PREFIX}SBOM 待併入、視同未實測":
        fails.append(f"finalize：fail 時待併入項目冠上未完成前綴（得到 {finalize({**base, 'status': 'fail', 'status_reason': 'x'})['status_reason']!r}）")
    done = merge(base, blocking=0, advisory=0, coverage=[ok("SBOM")])
    if finalize(done)["status"] != "pass" or not is_clean(done) or is_clean(base):
        fails.append("finalize／is_clean：子結果併入後為 pass；仍待併入不乾淨")
    g4 = {"gate": "G4", "status": "incomplete", "status_reason": "LLM 審查未在 CI 執行",
          "coverage": [{"control_id": "VS-G4-LLM-REVIEW", "state": "pending", "reason": "LLM 審查未在 CI 執行"}]}
    if (finalize(g4)["status_reason"] or "").count("LLM 審查未在 CI 執行") != 1 or "VS-G4-LLM-REVIEW 待併入" not in finalize(g4)["status_reason"]:
        fails.append(f"finalize：控制的 reason 已在閘門理由中就不再重複附上（得到 {finalize(g4)['status_reason']!r}）")
    if "（缺 syft）" not in (finalize({**g4, "coverage": [{**g4["coverage"][0], "reason": "缺 syft"}]})["status_reason"] or ""):
        fails.append("finalize：理由中沒有的 reason 仍要附上")
    sbom_only = merge({**base, "gate": "G1"}, blocking=0, advisory=0, coverage=[ok("SBOM"), ok("VS-G1-SBOM")])
    if finalize(sbom_only)["status"] != "incomplete" or "ASVS5-V15.2 缺席" not in (finalize(sbom_only)["status_reason"] or ""):
        fails.append(f"finalize：G1 的 KEV 控制缺席（不是 pending）也視同未實測（得到 {finalize(sbom_only)}）")
    if not is_clean(merge(sbom_only, blocking=0, advisory=0, coverage=[ok("ASVS5-V15.2")])):
        fails.append("finalize：G1 的必要控制都併入後為 pass")
    if not is_clean({**done, "gate": "G0"}):
        fails.append("finalize：必要控制只適用於 REQUIRED_CONTROLS 列出的閘門")
    # #583：G2、G3 也有必要控制（sarif_gate 推導的控制）。自報 pass、coverage 卻沒有這些控制 → incomplete
    required = lambda gid: [ok(c) for c in REQUIRED_CONTROLS[gid]]
    for gid in ("G2", "G3"):
        empty = {"gate": gid, "status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 0},
                 "coverage": [], "tools": []}
        f = finalize(empty)
        if f["status"] != "incomplete" or any(f"{c} 缺席" not in (f["status_reason"] or "") for c in REQUIRED_CONTROLS[gid]):
            fails.append(f"finalize：{gid} 自報 pass、coverage 為空 → incomplete，理由列出缺席的必要控制（得到 {f['status']}、{f['status_reason']!r}）")
        if not is_clean({**empty, "coverage": required(gid)}):
            fails.append(f"finalize：{gid} 的必要控制都在且 pass → pass")
    try:   # REQUIRED_CONTROLS 的 G2、G3 是 sarif_gate.GATE_CONTROLS 的另一份：兩邊不同步時這裡要失敗
        from sarif_gate import GATE_CONTROLS
        for gid, controls in GATE_CONTROLS.items():
            if sorted(REQUIRED_CONTROLS.get(gid, ())) != sorted(controls):
                fails.append(f"REQUIRED_CONTROLS[{gid}] 應與 sarif_gate.GATE_CONTROLS 相同（得到 {REQUIRED_CONTROLS.get(gid)}，應為 {list(controls)}）")
    except ImportError as e:
        fails.append(f"無法比對 REQUIRED_CONTROLS 與 sarif_gate.GATE_CONTROLS（{e}）")
    # #583：理由文字的去重不影響判定。自報 pass、status_reason 剛好含「<控制> 未實測」→ 仍是 incomplete，那一句不重複
    f = finalize({"gate": "G2", "status": "pass", "status_reason": "ASVS5-V13.3 未實測", "findings_count": {"blocking": 0, "advisory": 0},
                  "coverage": [unt("ASVS5-V13.3")], "tools": [{"name": "gitleaks", "state": "ran"}]})
    if f["status"] != "incomplete" or (f["status_reason"] or "").count("ASVS5-V13.3 未實測") != 1:
        fails.append(f"finalize：理由已含未實測的文字 → 仍是 incomplete、文字不重複（得到 {f['status']}、{f['status_reason']!r}）")
    na = {**base, "status": "not_applicable", "status_reason": "不適用", "coverage": []}
    if not is_clean(na) or finalize(na)["status"] != "not_applicable":
        fails.append("is_clean：not_applicable 算乾淨")
    for status in ("pass", "pending", "not_applicable"):
        gate = {**na, "status": status, "coverage": [unt("A")], "status_reason": "A 未實測"}
        result = finalize(gate)
        if result["status"] != "incomplete" or result["status_reason"] != "A 未實測" or is_clean(gate):
            fails.append(f"finalize：{status} 的理由已提及未實測控制，仍須判為 incomplete 且理由只列一次")
    na_status, na_reason = verdict(blocking=0, coverage=[pend("A")], not_applicable="不適用")
    na_pend = finalize({**na, "status": na_status, "status_reason": na_reason, "coverage": [pend("A")]})
    if na_pend["status"] != "incomplete" or "A 待併入" not in (na_pend["status_reason"] or "") or is_clean(na_pend):
        fails.append(f"finalize：宣告不適用但控制仍待併入，最終判定應為 incomplete（得到 {na_pend}）")
    if is_clean({**na, "tools": [{"name": "scanner", "state": "timeout"}]}):
        fails.append("is_clean：不適用與工具逾時同時出現應視為未完成")
    if is_clean({**done, "status": "pending"}):
        fails.append("is_clean：pending 不算乾淨")
    # #491：最終判定不採信自報的 status。閘門自報 pass，但控制未實測 → 至少 incomplete，理由寫出是哪個控制（fail-closed 不靠產生端沒有 bug）
    selfpass = {"gate": "G2", "status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 0},
                "coverage": [ok("ASVS5-V13.1"), unt("ASVS5-V13.3", "gitleaks 沒有結果")], "tools": [{"name": "gitleaks", "state": "ran"}]}
    f = finalize(selfpass)
    if f["status"] != "incomplete" or "ASVS5-V13.3 未實測（gitleaks 沒有結果）" not in (f["status_reason"] or ""):
        fails.append(f"finalize：自報 pass 但 coverage 有 untested → incomplete，理由含控制與原因（得到 {f['status']}、{f['status_reason']!r}）")
    allok = {**selfpass, "coverage": [ok("ASVS5-V13.1"), ok("ASVS5-V13.3")]}
    if finalize(allok)["status"] != "pass":
        fails.append(f"finalize：工具都 ran、控制都 pass → 維持 pass（得到 {finalize(allok)['status']}）")
    for st in ("missing", "error", "timeout"):
        f = finalize({**allok, "tools": [{"name": "envcheck", "state": "ran"}, {"name": "gitleaks", "state": st}]})
        if f["status"] != "incomplete" or f"gitleaks {st}" not in (f["status_reason"] or ""):
            fails.append(f"finalize：自報 pass 但工具 {st} → incomplete，理由含工具名稱與狀態（得到 {f['status']}、{f['status_reason']!r}）")
    # 已經是 incomplete／fail 的閘門，狀態不會因此改變：理由維持閘門自己寫的，不重複附上（staging G6 的 redteam 層實例）
    for st in ("incomplete", "fail"):
        own = {**allok, "gate": "G6", "status": st, "status_reason": "redteam 生成層未執行：未設定金鑰",
               "tools": [{"name": "promptfoo-redteam", "state": "missing"}], "coverage": [unt("LLM01:2025", "未設定金鑰")]}
        f = finalize(own)
        if (f["status"], f["status_reason"]) != (st, own["status_reason"]):
            fails.append(f"finalize：已是 {st} 的閘門，理由不重複附上工具與未實測（得到 {f['status']}、{f['status_reason']!r}）")

    # enforce：退出碼與 Markdown 跳脫
    # G2、G3 預設帶齊必要控制（#583）；G1 維持空的 coverage（既有情境的理由文字含 G1 的缺席說明）
    g = lambda gid, st, b=0, reason=None, cov=None: {
        "gate": gid, "status": st, "status_reason": reason, "findings_count": {"blocking": b, "advisory": 0},
        "coverage": list(cov) if cov is not None else (required(gid) if gid in ("G2", "G3") else []), "tools": []}
    inc = {"G1", "G2"}
    for label, gates, mode, rep, want in [
        ("shadow 永遠 0", {"G1": g("G1", "fail", 3)}, "shadow", None, 0),
        ("enforce 全部 pass", {"G2": g("G2", "pass"), "G3": g("G3", "pass")}, "enforce", None, 0),
        ("enforce G1 缺必要控制 → 2", {"G1": g("G1", "pass", cov=[ok("VS-G1-SBOM")])}, "enforce", None, 2),
        ("enforce 有 blocking → 1", {"G3": g("G3", "fail", 1)}, "enforce", None, 1),
        ("enforce 政策列出的閘門 incomplete → 2", {"G1": g("G1", "incomplete", reason="x")}, "enforce", None, 2),
        ("enforce 2 優先於 1", {"G1": g("G1", "incomplete", reason="x"), "G3": g("G3", "fail", 1)}, "enforce", None, 2),
        ("enforce 未列出的閘門 incomplete 只報告", {"G3": g("G3", "incomplete", reason="x")}, "enforce", None, 0),
        ("enforce 政策列出的閘門缺席 → 2", {"G1": None}, "enforce", None, 2),
        ("enforce 仍待併入經 finalize 變 incomplete → 2", {"G1": g("G1", "pass", cov=[pend("SBOM")])}, "enforce", None, 2),
        ("enforce 自稱 fail 但 blocking 為 0 → 1", {"G3": g("G3", "fail", 0)}, "enforce", None, 1),
        ("enforce 不合法但自稱有 blocking → 1", {"G3": Invalid("不符 schema", 2)}, "enforce", None, 1),
        ("mode 讀不到視同 enforce 並回 2", {"G3": g("G3", "pass")}, None, None, 2),
        ("report_only（靶場）→ 0", {"G1": g("G1", "fail", 5)}, "enforce", "靶場只報告", 0),
    ]:
        d = enforce(gates, mode=mode, incomplete_blocking_gates=inc, report_only=rep)
        if d["code"] != want:
            fails.append(f"enforce「{label}」退出碼應為 {want}（得到 {d['code']}：{d['block']} {d['errors']}）")
    # 假設判定（#334）：shadow 下以同一套規則算出 enforce 會怎麼判，只報告；實際退出碼一律 0
    for label, gates, pol, want in [
        ("乾淨 → 假設 0", {"G2": g("G2", "pass"), "G3": g("G3", "pass")}, inc, 0),
        ("有 blocking → 假設 1", {"G3": g("G3", "fail", 1)}, inc, 1),
        ("政策列出的閘門 incomplete → 假設 2", {"G1": g("G1", "incomplete", reason="x")}, inc, 2),
        ("兩者都有 → 假設 2", {"G1": g("G1", "incomplete", reason="x"), "G3": g("G3", "fail", 1)}, inc, 2),
        ("未列出的閘門 incomplete → 假設 0", {"G4": g("G4", "incomplete", reason="x")}, inc, 0),
        ("政策讀不到 → 假設 2", {"G3": g("G3", "pass")}, None, 2),
    ]:
        d = enforce(gates, mode="shadow", incomplete_blocking_gates=pol)
        h = d.get("hypothetical") or {}
        if d["code"] != 0 or h.get("code") != want:
            fails.append(f"假設判定「{label}」：實際應為 0、假設應為 {want}（得到 {d['code']}、{h}）")
    HYPO = "**假設為 enforce**："
    for label, gates, mode, rep, want in [
        ("shadow 有阻擋原因", {"G1": g("G1", "incomplete", reason="x"), "G3": g("G3", "fail", 1)}, "shadow", None,
         HYPO + "exit 2 — G1 incomplete（政策：enforce 下未完成也擋）；G3 fail（blocking 1）"),
        ("shadow 乾淨", {"G3": g("G3", "pass")}, "shadow", None, HYPO + "exit 0（沒有 blocking 發現）"),
        ("shadow 只報告的閘門附註", {"G4": g("G4", "incomplete", reason="x")}, "shadow", None,
         HYPO + "exit 0（沒有 blocking 發現；G4 incomplete 依政策只報告（不在 incomplete\\_gate\\_is\\_blocking\\_in\\_enforce））"),
        ("enforce 不印", {"G3": g("G3", "fail", 1)}, "enforce", None, None),
        ("靶場不印", {"G3": g("G3", "fail", 1)}, "shadow", "靶場只報告", None),
    ]:
        md = enforce(gates, mode=mode, incomplete_blocking_gates=inc, report_only=rep)["markdown"].split("\n")
        got = [ln for ln in md if ln.startswith(HYPO)]
        if got != ([want] if want else []):
            fails.append(f"假設判定的 summary 行「{label}」應為 {want!r}（得到 {got}）")
    # enforce 下輸出與 #334 之前相同（字面值取自 main 的輸出）
    d = enforce({"G1": g("G1", "incomplete", reason="x"), "G3": g("G3", "fail", 1), "G4": g("G4", "incomplete", reason="y")},
                mode="enforce", incomplete_blocking_gates=inc)
    tail = d["markdown"].split("\n")[-1]
    if (d["block"], d["notes"], d["hypothetical"]) != (["G1 incomplete（政策：enforce 下未完成也擋）", "G3 fail（blocking 1）"],
                                                      ["G4 incomplete 依政策只報告（不在 incomplete_gate_is_blocking_in_enforce）"], None) \
            or tail != "**判定：阻擋** — G1 incomplete（政策：enforce 下未完成也擋）；G3 fail（blocking 1）":
        fails.append(f"enforce 的阻擋原因、附註與判定行應與 #334 之前相同（得到 {d['block']}、{d['notes']}、{tail!r}）")
    # artifact 完整性失敗（#598）：G4 不在政策清單，帶 TAMPER_MARK 的 incomplete 仍記 2；shadow 實際 0、假設 2；
    # 不帶標記的 G4 incomplete 照舊只報告；pending 不看標記
    tam = g("G4", "incomplete", reason=TAMPER_MARK + "g4-review 的 digest 不符")
    d = enforce({"G4": tam}, mode="enforce", incomplete_blocking_gates=inc)
    if d["code"] != 2 or not any("artifact 完整性失敗" in b for b in d["block"]) or d["notes"]:
        fails.append(f"enforce：帶 TAMPER_MARK 的 incomplete 不看政策清單一律記 2（得到 {d['code']}、{d['block']}、{d['notes']}）")
    d = enforce({"G4": tam}, mode="shadow", incomplete_blocking_gates=inc)
    if d["code"] != 0 or (d.get("hypothetical") or {}).get("code") != 2:
        fails.append(f"shadow：帶 TAMPER_MARK 的實際退出碼不變（0）、假設判定為 2（得到 {d['code']}、{d.get('hypothetical')}）")
    d = enforce({"G4": g("G4", "pending", reason=TAMPER_MARK)}, mode="enforce", incomplete_blocking_gates=inc)
    if d["code"] != 0:
        fails.append(f"enforce：pending 不看 TAMPER_MARK（得到 {d['code']}）")
    want = HYPO + "exit 2 — blocking-policy 無法讀取：未完成的閘門一律視為阻擋"
    got = [ln for ln in enforce({"G3": g("G3", "pass")}, mode="shadow", incomplete_blocking_gates=None)["markdown"].split("\n")
           if ln.startswith(HYPO)]
    if got != [want]:
        fails.append(f"假設判定的 summary 行「shadow 政策讀不到」應寫明原因 {want!r}（得到 {got}）")
    # #336：判定行寫實際結果；政策讀不到但實際不擋（shadow、靶場只報告）→ 另印設定錯誤警告，不讓它看起來像正常通過
    WARN = "⚠ 設定錯誤："
    POL_ERR = "blocking-policy 無法讀取：未完成的閘門一律視為阻擋"
    for label, mode, pol, rep, want_code, want_verdict, want_warn in [
        ("shadow＋政策讀不到", "shadow", None, None, 0, "**判定：不阻擋**（shadow 只報告）", WARN + POL_ERR),
        ("shadow 政策可讀", "shadow", inc, None, 0, "**判定：不阻擋**（shadow 只報告）", None),
        # enforce：字面值取自 #336 之前 main 的輸出，一字不變、不印警告（原因已在判定行）
        ("enforce＋政策讀不到", "enforce", None, None, 2, "**判定：阻擋** — " + POL_ERR, None),
        ("靶場只報告＋政策讀不到", "enforce", None, "靶場只報告", 0, "**判定：不阻擋**（靶場只報告）", WARN + POL_ERR),
        ("shadow 靶場只報告＋政策讀不到（shadow 優先，維持現狀）", "shadow", None, "靶場只報告", 0, "**判定：不阻擋**（shadow 只報告）",
         WARN + POL_ERR),
    ]:
        d = enforce({"G3": g("G3", "pass")}, mode=mode, incomplete_blocking_gates=pol, report_only=rep)
        lines = d["markdown"].split("\n")
        vlines = [ln for ln in lines if ln.startswith("**判定：")]
        warns = [ln for ln in lines if ln.startswith(WARN)]
        if d["code"] != want_code or vlines != [want_verdict] or warns != ([want_warn] if want_warn else []):
            fails.append(f"判定行與設定錯誤警告「{label}」：應為 exit {want_code}、{want_verdict!r}、警告 {want_warn!r}"
                         f"（得到 {d['code']}、{vlines}、{warns}）")
    warns = [ln for ln in enforce({"G3": g("G3", "pass")}, mode="shadow", incomplete_blocking_gates=inc,
                                  errors=["see [x](http://evil) @bob |a"])["markdown"].split("\n") if ln.startswith(WARN)]
    if len(warns) != 1 or "\\[x\\]\\(http://evil\\)" not in warns[0] or "@bob" in warns[0] or "\\|a" not in warns[0]:
        fails.append(f"設定錯誤警告須跳脫連結、表格與 @（得到 {warns}）")
    d = enforce({"G3": g("G3", "incomplete", reason="see [x](http://evil) @bob |a")}, mode="enforce", incomplete_blocking_gates=None)
    if d["code"] != 2 or "\\[x\\]\\(http://evil\\)" not in d["markdown"] or "@bob" in d["markdown"] or "\\|a" not in d["markdown"]:
        fails.append("enforce：政策讀不到時未完成一律擋；Markdown 須跳脫連結、表格與 @")
    if d["outputs"] != {"g3_status": "incomplete", "g3_blocking": "0"}:
        fails.append(f"enforce outputs 應含各閘門 status／blocking（得到 {d['outputs']}）")

    # blackbox_health：靶場驗收與外部目標
    tools = lambda *names: [{"name": n, "state": "ran"} for n in names]
    req = {"G5": ["vibesec-g5-api-probes"], "G6": ["promptfoo-eval", "vibesec-g6-cost-probe"]}
    lab_ok = {"G5": {**g("G5", "fail", 3), "tools": tools("vibesec-g5-api-probes")},
              "G6": {**g("G6", "fail", 1), "tools": tools("promptfoo-eval", "vibesec-g6-cost-probe")}}
    if blackbox_health(lab_ok, lab=True, required_tools=req):
        fails.append(f"靶場：fail、有 blocking、必要工具都執行 → 健康（得到 {blackbox_health(lab_ok, lab=True, required_tools=req)}）")
    for label, gates, rt, jr in [
        ("靶場 G5 pass（偵測退步）", {**lab_ok, "G5": {**lab_ok["G5"], "status": "pass", "findings_count": {"blocking": 0, "advisory": 0}}}, req, "success"),
        ("靶場必要工具未執行", {**lab_ok, "G6": {**lab_ok["G6"], "tools": tools("promptfoo-eval")}}, req, "success"),
        ("靶場取不到必要工具清單", lab_ok, {}, "success"),
        ("job 失敗", lab_ok, req, "failure"),
        ("缺閘門結果", {**lab_ok, "G6": None}, req, "success"),
    ]:
        if not blackbox_health(gates, lab=True, required_tools=rt, job_result=jr):
            fails.append(f"blackbox_health「{label}」應回報問題")
    ext = {"G5": g("G5", "pass"), "G6": g("G6", "not_applicable", reason="不適用")}
    if blackbox_health(ext, lab=False, required_tools=None):
        fails.append("外部目標：pass／not_applicable → 健康")
    if not blackbox_health({**ext, "G5": g("G5", "incomplete", reason="缺 token")}, lab=False, required_tools=None):
        fails.append("外部目標：incomplete → 問題")
    cfg = {"gates": {"g5_dast_api": {"tools": ["zap-baseline", "api-probes"]}, "g6_ai_red_team": {"tools": ["promptfoo", "garak"]}}}
    if required_tools(cfg) != {"G5": ["zap-baseline", "vibesec-g5-api-probes"], "G6": ["promptfoo-eval", "garak", "vibesec-g6-cost-probe"]}:
        fails.append(f"required_tools 對照錯誤：{required_tools(cfg)}")

    # CLI：schema 驗證、--mode 只能升級
    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        good = {"gate": "G3", "status": "pass", "status_reason": None, "mode": "shadow", "scope": "full",
                "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:01:00Z", "tools": [],
                "findings_count": {"blocking": 0, "advisory": 0}, "coverage": required("G3")}
        (D / "g3.json").write_text(json.dumps(good)); (D / "bad.json").write_text("{")
        (D / "g2.json").write_text(json.dumps({**good, "gate": "G2", "status": "weird"}))
        gates = _load_gates(["G3=" + str(D / "g3.json"), "G1=" + str(D / "bad.json"), "G2=" + str(D / "g2.json"),
                             "G4=" + str(D / "none.json")], ROOT)
        if not isinstance(gates["G3"], dict) or not isinstance(gates["G1"], Invalid) or not isinstance(gates["G2"], Invalid) \
                or gates["G4"] is not None:
            fails.append(f"_load_gates：合法 → dict；無法解析／不符 schema → Invalid；缺檔 → None（得到 {gates}）")
        mode, inc, _, errs, notes = _read_settings(ROOT, None)
        real = __import__("yaml").safe_load((ROOT / "vibesec.yaml").read_text(encoding="utf-8")).get("mode")
        if mode != real or errs or notes:
            fails.append(f"_read_settings：mode 取自受信任設定（{real}）（得到 {mode}，{errs}，{notes}）")
        if _read_settings(ROOT, "enforce")[0] != "enforce":
            fails.append("--mode enforce 可以升級")
        # 受信任設定是 enforce：--mode shadow 不得降級，並在 summary 註明已忽略（#200：規則在 vibesec_policy，只有一份）
        from vibesec_policy import POLICY_UNREADABLE, set_mode_line, temp_policy_root
        with temp_policy_root() as tr:
            vbp = tr / "vibesec.yaml"
            text = vbp.read_text(encoding="utf-8")

            def set_mode(line):   # 每一輪都從原本的內容改起
                vbp.write_text(text, encoding="utf-8")
                set_mode_line(vbp, line)
            set_mode("mode: enforce")
            mode, inc, _, errs, notes = _read_settings(tr, "shadow")
            if mode != "enforce" or errs or not any("降級" in n for n in notes):
                fails.append(f"--mode shadow 不得降級受信任設定的 enforce，並附註（得到 {mode}，{errs}，{notes}）")
            d = enforce({"G3": good}, mode=mode, incomplete_blocking_gates=inc, errors=errs, notes=notes)
            if not any("降級" in n for n in d["notes"]) or "降級" not in d["markdown"] or d["code"] != 0:
                fails.append(f"忽略降級的附註寫進 summary、不影響退出碼（得到 {d['code']}：{d['markdown'][-200:]}）")
            # 受信任的 mode 缺席或不合法 → 記為錯誤（政策讀不到）、視同 enforce、退出碼 2
            for line in ("", "mode: Enforce"):
                set_mode(line)
                mode, inc, _, errs, notes = _read_settings(tr, None)
                d = enforce({"G3": good}, mode=mode, incomplete_blocking_gates=inc, errors=errs, notes=notes)
                if d["code"] != 2 or d["mode"] != "enforce" or not any(e.startswith(POLICY_UNREADABLE + "（") for e in errs):
                    fails.append(f"受信任的 mode {line or '缺席'} → 錯誤、視同 enforce、退出碼 2（得到 {d['code']}、{d['mode']}、{errs}）")
            vbp.write_text(text, encoding="utf-8")
            # 政策檔壞掉但 mode 合法：mode 照樣讀得到（shadow 下只報告，與 #200 之前相同），未完成的閘門一律擋
            pol = tr / "config/policy/blocking-policy.yaml"
            pol_text = pol.read_text(encoding="utf-8")
            pol.write_text("blocking: [\n", encoding="utf-8")
            for req, want in ((None, real), ("enforce", "enforce")):
                mode, inc, _, errs, _ = _read_settings(tr, req)
                if mode != want or inc is not None or not errs:
                    fails.append(f"政策檔壞掉、--mode {req!r} → mode {want}、未完成的閘門一律擋、記為錯誤（得到 {mode}、{inc}、{errs}）")
            pol.write_text(pol_text, encoding="utf-8")
            # --mode 打錯 → 記為錯誤（寫明是覆寫值，不是政策讀不到）、mode 視同 enforce，不得默默以設定值執行；政策照常讀取
            try:
                mode, inc, _, errs, _ = _read_settings(tr, "x")
            except Exception as e:
                mode, inc, errs = f"例外 {type(e).__name__}", None, []
            if mode is not None or inc is None or len(errs) != 1 or "mode 覆寫值不合法：'x'" not in errs[0] \
                    or errs[0].startswith(POLICY_UNREADABLE):
                fails.append(f"--mode 不合法 → 記為錯誤（覆寫值，不是政策讀不到）、mode 不明、政策照常讀取（得到 {mode}、{inc}、{errs}）")
        out = D / "out.txt"
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            rc = main(["enforce", "--trusted-root", str(ROOT), "--gate", "G3=" + str(D / "g3.json"), "--github-output", str(out),
                       "--partial", "selftest：只看 outputs"])   # repo 的 mode 可能是 enforce（ci_validate 的副本）：G1、G2 不補成缺席
        if rc != 0 or "g3_status=pass" not in out.read_text():
            fails.append(f"CLI enforce：exit 0 並寫出 outputs（得到 {rc}）")
        # #491 的重現：G2 自報 pass，但 gitleaks missing、ASVS5-V13.3 untested → enforce 下 exit 2（以前 exit 0、「沒有 blocking 發現」）
        (D / "g2-self-pass.json").write_text(json.dumps({
            **good, "gate": "G2", "tools": [{"name": "gitleaks", "state": "missing"}],
            "coverage": [{"control_id": "ASVS5-V13.3", "state": "untested", "reason": None}]}))
        md = D / "g2.md"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = main(["enforce", "--trusted-root", str(ROOT), "--mode", "enforce", "--gate", "G2=" + str(D / "g2-self-pass.json"),
                       "--markdown-out", str(md)])
        text = md.read_text(encoding="utf-8")
        if rc != 2 or "`incomplete`" not in text or "gitleaks missing" not in text:
            fails.append(f"CLI enforce：G2 自報 pass 但 gitleaks missing、控制 untested → exit 2、表格為 incomplete 並寫明工具（得到 {rc}）")
        # 受信任樹的政策檔讀不到 → enforce 下阻擋（退出碼 2），即使閘門自己報 pass：閘門腳本在政策讀不到時記 incomplete，
        # 不在 incomplete_gate_is_blocking_in_enforce 的閘門（G0、G3–G6）就靠這一道擋下（#170、#171）
        from vibesec_policy import broken_policy_root
        with broken_policy_root() as pr:
            md = D / "status.md"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(["enforce", "--trusted-root", str(pr), "--mode", "enforce", "--gate", "G3=" + str(D / "g3.json"),
                           "--markdown-out", str(md)])
            if rc != 2 or "**判定：阻擋**" not in md.read_text(encoding="utf-8") or "blocking-policy 無法讀取" not in md.read_text(encoding="utf-8"):
                fails.append(f"CLI enforce：受信任樹的政策檔讀不到 → 退出碼 2、判定阻擋並寫明原因（得到 {rc}）")
        out.write_text("")
        with contextlib.redirect_stdout(io.StringIO()):
            main(["blackbox", "--trusted-root", str(ROOT), "--gate", "G5=" + str(D / "none.json"), "--github-output", str(out)])
        line = out.read_text().strip()
        if not line.startswith("blackbox_problems=") or not json.loads(line.split("=", 1)[1]):
            fails.append(f"CLI blackbox：問題清單以 JSON 寫入 blackbox_problems（得到 {line!r}）")
    fails += _json_out_selftest()
    # 待裁決的 blocking 發現（GLOSSARY.md、#214）：閘門 pending 卻有 blocking 計數 → enforce 依計數擋（code 1）。summary 的表格
    # 與阻擋理由標成「pending（blocking N，待裁決）」，不再看起來像矛盾；也不再附「依政策只報告」（已經被計數擋下）。
    # label 與 outputs（<gate>_status）不變：staging 的 issue 腳本讀它們
    pr_gate = {"gate": "G4", "status": "pending", "status_reason": "待人工裁決：blocking 發現尚未裁決：VS-1", "mode": "shadow",
               "scope": "full", "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00", "tools": [],
               "findings_count": {"blocking": 1, "advisory": 0}, "coverage": []}
    d = enforce({"G4": pr_gate}, mode="enforce", incomplete_blocking_gates={"G1", "G2"})
    if d["code"] != 1 or "| G4 | `pending`（blocking 1，待裁決） |" not in d["markdown"] \
            or "G4 pending（blocking 1，待裁決）" not in d["markdown"] or any("依政策只報告" in n for n in d["notes"]) \
            or d["outputs"]["g4_status"] != "pending" or d["outputs"]["g4_blocking"] != "1":
        fails.append(f"pending＋blocking 計數 → 擋（code 1）、summary 標示待裁決、不附「依政策只報告」、outputs 不變（得到 {d['code']}、"
                     f"{d['notes']}、{d['outputs']}：{d['markdown'][-400:]}）")
    d = enforce({"G4": pr_gate}, mode="shadow", incomplete_blocking_gates={"G1", "G2"})
    if d["code"] != 0 or "| G4 | `pending`（blocking 1，待裁決） |" not in d["markdown"]:
        fails.append(f"shadow 下只報告，表格同樣標示待裁決（得到 {d['code']}）")
    d = enforce({"G4": dict(pr_gate, findings_count={"blocking": 0, "advisory": 0})}, mode="enforce", incomplete_blocking_gates={"G1", "G2"})
    if d["code"] != 0 or "待裁決" in d["markdown"].split("| G4 |")[1].split("|")[1] or not any("依政策只報告" in n for n in d["notes"]):
        fails.append(f"pending 但計數為 0 → 不標待裁決、照舊依政策只報告（得到 {d['code']}、{d['notes']}）")
    fails += _absent_and_contradiction_selftest()
    return fails


def _absent_and_contradiction_selftest() -> list[str]:
    """#551：政策列出卻沒傳入的閘門視為缺席（--partial 明示例外）；自報 pass／not_applicable 卻有 blocking → fail；
    黑箱驗收讀不到設定 → 不健康。"""
    import contextlib, io, tempfile
    from vibesec_policy import tree_copy
    fails: list[str] = []
    base = {"mode": "enforce", "scope": "full", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:01:00Z",
            "tools": [], "status_reason": None}
    cover = lambda gid: [{"control_id": c, "state": "pass", "reason": None} for c in REQUIRED_CONTROLS[gid]]
    g3 = {**base, "gate": "G3", "status": "pass", "findings_count": {"blocking": 0, "advisory": 0}, "coverage": cover("G3")}
    # 純函式：補上的閘門、partial 改列附註、report_only 與政策讀不到不補
    g, n = with_policy_gates({"G3": g3}, {"G1", "G2"})
    if set(g) != {"G1", "G2", "G3"} or g["G1"] is not None or n:
        fails.append(f"with_policy_gates：政策列出卻沒傳入的 G1、G2 應補成缺席（得到 {sorted(g)}、{n}）")
    g, n = with_policy_gates({"G3": g3}, {"G1", "G2"}, partial="nightly")
    if set(g) != {"G3"} or not n or "G1、G2 不在本次範圍" not in n[0] or "nightly" not in n[0]:
        fails.append(f"with_policy_gates：--partial 時不補、改列附註並寫明理由（得到 {sorted(g)}、{n}）")
    for label, kw, inc in (("report_only", {"report_only": "靶場只報告"}, {"G1"}), ("政策讀不到", {}, None)):
        g, n = with_policy_gates({"G3": g3}, inc, **kw)
        if set(g) != {"G3"} or n:
            fails.append(f"with_policy_gates（{label}）：不補（得到 {sorted(g)}、{n}）")
    # CLI：enforce 下只傳 G3（pass）→ 以前 exit 0；現在 G1、G2 缺席 → exit 2。--partial → exit 0 並附註
    with tempfile.TemporaryDirectory() as d, tree_copy("mode: enforce") as tree:
        D = pathlib.Path(d)
        (D / "g3.json").write_text(json.dumps(g3))
        for label, extra, code, want in (("沒有 --partial", [], 2, "G1 missing"), ("--partial", ["--partial", "nightly G3 全量"], 0,
                                                                                  "不在本次範圍")):
            out = D / "v.json"
            out.unlink(missing_ok=True)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = main(["enforce", "--trusted-root", str(tree), "--gate", "G3=" + str(D / "g3.json"), *extra,
                           "--json-out", str(out)])
            got = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
            if rc != code or want not in json.dumps(got, ensure_ascii=False):
                fails.append(f"CLI enforce（{label}）：應為 exit {code} 且含「{want}」（得到 {rc}、{got.get('reason')}、{got.get('notes')}）")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = main(["enforce", "--trusted-root", str(tree), "--gate", "G3=" + str(D / "g3.json"), "--partial", " "])
        if rc != 2:
            fails.append(f"CLI enforce：--partial 沒寫理由 → exit 2（得到 {rc}）")
    # 自報 pass／not_applicable 卻有 blocking → fail；pending 帶 blocking（待裁決）維持 pending
    for st in ("pass", "not_applicable"):
        bad = {**g3, "status": st, "findings_count": {"blocking": 2, "advisory": 0}}
        f = finalize(bad)
        if f["status"] != "fail" or "卻有 blocking 2" not in (f.get("status_reason") or "") or is_clean(bad):
            fails.append(f"finalize：自報 {st} 卻有 blocking 2 → fail、不乾淨（得到 {f['status']}、{f.get('status_reason')!r}）")
        if blackbox_health({"G5": {**bad, "gate": "G5"}}, lab=False, required_tools=None) == []:
            fails.append(f"blackbox_health：外部目標自報 {st} 卻有 blocking → 不健康")
    waiting = {**g3, "status": "pending", "status_reason": "待人工裁決", "findings_count": {"blocking": 1, "advisory": 0}}
    if finalize(waiting)["status"] != "pending":
        fails.append("finalize：pending 帶 blocking（待裁決）維持 pending")
    if finalize(g3)["status"] != "pass":
        fails.append("finalize：沒有 blocking 的 pass 不變")
    # 靶場驗收的必要工具：清單缺席或不是清單 → 不給該閘門（回報無法取得），不退回只要求 EXTRA_REQUIRED
    for label, cfg in (("cfg 讀不到", None), ("沒有 gates", {}), ("tools 缺席", {"gates": {"g6_ai_red_team": {}}}),
                       ("tools 不是清單", {"gates": {"g6_ai_red_team": {"tools": "promptfoo"}}}),
                       ("閘門不是 mapping", {"gates": {"g6_ai_red_team": ["promptfoo"]}})):
        if "G6" in required_tools(cfg):
            fails.append(f"required_tools（{label}）：不應給 G6（得到 {required_tools(cfg)}）")
    rt = required_tools({"gates": {"g6_ai_red_team": {"tools": ["promptfoo"]}}})
    if rt.get("G6") != ["promptfoo-eval", "vibesec-g6-cost-probe"]:
        fails.append(f"required_tools：有清單時照舊加上 EXTRA_REQUIRED（得到 {rt}）")
    # CLI blackbox：受信任的 vibesec.yaml 讀不到 → 問題清單寫明
    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        out = D / "out.txt"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            main(["blackbox", "--trusted-root", str(D), "--gate", "G5=" + str(D / "none.json"), "--lab", "--github-output", str(out)])
        line = out.read_text(encoding="utf-8").strip() if out.is_file() else ""
        probs = json.loads(line.split("=", 1)[1]) if line.startswith("blackbox_problems=") else []
        if not any("受信任設定讀不到" in x for x in probs):
            fails.append(f"CLI blackbox：受信任設定讀不到 → 問題清單寫明（得到 {probs}）")
    return fails


def _json_out_selftest() -> list[str]:
    """enforce --json-out（#318）：報告彙整照抄的機器可讀判定。預期值寫成字面值，不從程式推導。"""
    import contextlib, io, tempfile
    from vibesec_policy import tree_copy
    fails: list[str] = []
    base = {"mode": "shadow", "scope": "diff", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:01:00Z",
            "tools": [], "coverage": []}
    cover = lambda gid: [{"control_id": c, "state": "pass", "reason": None} for c in REQUIRED_CONTROLS[gid]]   # 必要控制（#583）
    g3 = {**base, "gate": "G3", "status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 2},
          "coverage": cover("G3")}
    g2 = {**base, "gate": "G2", "status": "fail", "status_reason": None, "findings_count": {"blocking": 1, "advisory": 0},
          "coverage": cover("G2")}
    want_gates = [
        {"gate": "G3", "status": "pass", "status_reason": None, "blocking": 0, "advisory": 2},
        {"gate": "G2", "status": "fail", "status_reason": None, "blocking": 1, "advisory": 0},
        {"gate": "G4", "status": "incomplete", "status_reason": "沒有產出閘門結果（incomplete ≠ pass）",
         "blocking": None, "advisory": None},
    ]
    cases = [
        ("shadow", 0, "shadow 只報告；本次只判定 G3、G2、G4（selftest：只看 --json-out 的形狀）；政策列出的 G1 不在本次範圍",
         {"exit_code": 1, "reason": "G2 fail（blocking 1）"}),
        ("enforce", 1, "G2 fail（blocking 1）", None),
    ]
    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        (D / "g3.json").write_text(json.dumps(g3)); (D / "g2.json").write_text(json.dumps(g2))
        for mode, code, reason, hypo in cases:
            with tree_copy(f"mode: {mode}") as tree:
                out = D / f"verdict-{mode}.json"
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        rc = main(["enforce", "--trusted-root", str(tree), "--gate", "G3=" + str(D / "g3.json"),
                                   "--gate", "G2=" + str(D / "g2.json"), "--gate", "G4=" + str(D / "none.json"),
                                   "--partial", "selftest：只看 --json-out 的形狀", "--json-out", str(out)])
                except SystemExit as e:
                    fails.append(f"--json-out（{mode}）：CLI 不接受（SystemExit {e.code}）"); continue
                try:
                    got = json.loads(out.read_text(encoding="utf-8"))
                except (OSError, ValueError) as e:
                    fails.append(f"--json-out（{mode}）：沒有寫出可解析的 JSON（{type(e).__name__}）"); continue
                want = {"mode": mode, "report_only": None, "gates": want_gates, "exit_code": code, "reason": reason,
                        "hypothetical": hypo}
                diff = {k: (got.get(k), v) for k, v in want.items() if got.get(k) != v}
                if rc != code or diff:
                    fails.append(f"--json-out（{mode}）：退出碼 {rc}（應為 {code}）；不符的欄位（得到, 應為）：{diff}")
                if "notes" not in got or "errors" not in got:
                    fails.append(f"--json-out（{mode}）：要有 notes 與 errors 欄位（得到 {sorted(got)}）")
    return fails


if __name__ == "__main__":
    sys.exit(main())
