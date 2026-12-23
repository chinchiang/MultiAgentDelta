#!/usr/bin/env python3
"""VibeSec：PR 的 CI 和基準 PR 逐項比對（#240）。只讀 GitHub API（gh），不碰任何判定邏輯。

workflow 文件「判準」的 CI 一節：check 數量與閘門表格要和最近一個合併的 PR 相同；G1 的已知漏洞筆數和當天 main 的 nightly 比。
以前每次都要臨時拼湊指令，本腳本一次輸出：
  1. check：兩邊各狀態的數量、名稱與結果的差異、不是 workflow（github-actions）產生的 check 及其來源（app）
  2. 閘門表格：pr-gates 的 VibeSec Summary job 裡 `| G… |` 那幾行，逐列比對
  3. G1：已知漏洞（非 KEV）筆數、KEV 命中數、slopcheck 是否略過；PR 的已知漏洞筆數再和當天（UTC）main 的 nightly 比
  3a. G3 工具剖析失敗（#456）：PR summary log 的 semgrep「工具通知清單」和同一個 nightly 的 semgrep 全量 job log 的清單比對；
      以（種類, 規則, 檔案）計則數（多重集合），規則先去掉 runner 的暫存路徑前綴
  4. 假設判定：summary 的「**假設為 enforce**：」那一行（shadow 下 enforce 會怎麼判，#334）
  5. validate：repo-validate 三次執行（PR 版、受信任樹版、enforce 副本）各自的錯誤數、警告數與警告內容
  6. 結論：差異分成「預期內」與「需要說明」
預期內只有這幾種，其餘都算需要說明：
  - Dependabot 的 `.github/dependabot.yml` 設定驗證 check 只出現在一邊（GitHub 在 PR 改到該檔時才建立）
  - G1 已知漏洞筆數和當天 nightly 相同（漏洞資料庫每天更新，不和基準 PR 比）
  - G1 說明欄的「忽略的 allowlist 條目」句只出現在一邊，而且那一邊的 slopcheck 有掃描（改到相依清單或規則檔，含 *.md；#210）
  - 假設判定只在 PR 有（基準的受信任樹在 #334 之前），或只在基準有而 PR 的模式是 enforce（不輸出假設判定）
  - G3 的工具通知都在 nightly 的清單裡；G3 列的差異只來自 semgrep 的工具剖析失敗（blocking、advisory 相同，說明只有
    「N 則工具執行通知、其中 N 則是工具剖析失敗」與 semgrep 負責的未實測控制，N 等於清單則數），而且兩邊的清單都在 nightly 裡
  - 假設判定只差在「G3 incomplete 依政策只報告（…）」那一句，而且 G3 列的差異已依上一條歸為預期內

用法：
  python3 -I scripts/compare_ci.py <PR> --baseline <PR>
  python3 scripts/compare_ci.py selftest
前置需求：GitHub CLI `gh >= 2.97.0`（讀取 job log 需要 `gh api --allow-escape-sequences`；#274）。
退出碼：0 只有預期內差異；1 有需要說明的差異；
       2 無法比對（gh 版本低於 2.97.0、CI 未完成、找不到 run 或 job、log 缺少需要的行、PR 或 nightly 的工具通知清單讀不到、
         gh／API 失敗；incomplete ≠ pass）；4 用法錯誤。基準 PR 的清單讀不到不算無法比對：G3 列有差異時照舊列為需要說明。
CI 未完成：PR 的 check 或 workflow run 還沒結束，或 github-actions 的 check 數少於這些 run 的 job 數。這時不比對。
不輪詢、不寫入 GitHub（不留言、不合併）。
"""
from __future__ import annotations
import collections, json, re, subprocess, sys
from dataclasses import dataclass, field
from typing import NamedTuple


class InputError(Exception):
    """無法比對（CI 未完成、找不到 run、log 缺行、API 失敗）：exit 2，不得當成沒有差異。"""


# ---------------------------------------------------------------- 純函式：解析 log
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ?")


def log_lines(text: str) -> list[str]:
    """job log → 去掉 ANSI 色碼與行首時間戳的行。"""
    return [_STAMP.sub("", _ANSI.sub("", ln)) for ln in text.replace("\r\n", "\n").split("\n")]


def parse_gate_table(text: str) -> dict[str, list[str]]:
    """VibeSec Summary job log → {閘門: [狀態, blocking, advisory, 說明]}。同一列重複出現只算一次；
    同一閘門有兩種不同的列、或一列都沒有 → InputError。"""
    rows: dict[str, list[str]] = {}
    for ln in log_lines(text):
        m = re.match(r"^\|\s*(G\d)\s*\|(.*)\|\s*$", ln)
        if not m:
            continue
        cells = [c.strip() for c in m[2].split("|")]
        if m[1] in rows and rows[m[1]] != cells:
            raise InputError(f"閘門表格的 {m[1]} 有兩種不同的列：{rows[m[1]]}、{cells}")
        rows[m[1]] = cells
    if not rows:
        raise InputError("VibeSec Summary 的 log 裡沒有閘門表格（`| G… |` 行）")
    return dict(sorted(rows.items()))


HYPO_PREFIX = "**假設為 enforce**："
_MODE_LINE = re.compile(r"^模式：`(shadow|enforce)`")


class Hypothetical(NamedTuple):
    line: str | None   # 假設判定那一行；None＝沒有
    mode: str | None   # summary 的「模式：」；None＝讀不到


def parse_hypothetical(text: str) -> Hypothetical:
    """VibeSec Summary job log → (假設判定那一行, 模式)。沒有那一行 → None（#334 之前的受信任樹，或 enforce 不輸出）；
    同一份 log 有兩種不同的假設判定 → InputError。模式讀不到 → None。"""
    lines = log_lines(text)
    hypo = {ln.strip() for ln in lines if ln.startswith(HYPO_PREFIX)}
    if len(hypo) > 1:
        raise InputError(f"VibeSec Summary 有兩種不同的假設判定：{sorted(hypo)}")
    mode = next((m[1] for ln in lines if (m := _MODE_LINE.match(ln))), None)
    return Hypothetical(next(iter(hypo)) if hypo else None, mode)


class ValidateRun(NamedTuple):
    passed: int
    warnings: int
    errors: int
    warn_lines: tuple
    err_lines: tuple


VALIDATE_LABELS = ("PR 版", "受信任樹版", "enforce 副本")
_VALIDATE_SUMMARY = re.compile(r"通過 (\d+) 項；警告 (\d+)；錯誤 (\d+)")


def parse_validate(text: str, trusted: str | None = None) -> list[ValidateRun]:
    """validate 的 job log → 三次執行（依序：PR 版、受信任樹版、enforce 副本）。
    trusted 是受信任驗證 job 的 log（#508 起受信任樹版移到獨立的 job）：有它時 text 應剛好兩行摘要（PR 版、enforce 副本）、
    trusted 剛好一行；沒有它（#508 之前的 run）時 text 應剛好三行。行數不對 → InputError。
    摘要行之後緊接著的 WARN／ERR 行屬於那一次；中間隔了別的行就不再收。"""
    if trusted is not None:
        own, tr = _validate_runs(text), _validate_runs(trusted)
        if len(own) != 2 or len(tr) != 1:
            raise InputError(f"repo-validate 的 log 應有 2 行 validate 摘要、受信任驗證的 log 應有 1 行（找到 {len(own)}、{len(tr)} 行）")
        return [own[0], tr[0], own[1]]
    runs = _validate_runs(text)
    if len(runs) != len(VALIDATE_LABELS):
        raise InputError(f"repo-validate 的 log 應有 {len(VALIDATE_LABELS)} 行 validate 摘要（找到 {len(runs)} 行）")
    return runs


def _validate_runs(text: str) -> list[ValidateRun]:
    runs: list[ValidateRun] = []
    collecting = False
    for ln in log_lines(text):
        if m := _VALIDATE_SUMMARY.fullmatch(ln.strip()):
            runs.append(ValidateRun(int(m[1]), int(m[2]), int(m[3]), (), ()))
            collecting = True
        elif collecting and (m := re.match(r"^\s+(WARN|ERR) ", ln)):
            field = "warn_lines" if m[1] == "WARN" else "err_lines"
            runs[-1] = runs[-1]._replace(**{field: getattr(runs[-1], field) + (ln.strip(),)})
        else:
            collecting = False
    return runs


class G1Info(NamedTuple):
    known: int          # 已知漏洞（非 KEV）筆數
    kev_hits: int       # KEV 命中數
    slop_skipped: bool  # slopcheck 因為沒有相依清單或規則檔變更而略過


# g1_slopcheck.py 印在 stderr 的結果行：略過一種、有掃描四種（通過、阻擋、無法完成、未實測）。
# 「有掃描」要找到正面證據；兩種都找不到（例如措辭改了）→ 無法比對，不推定為有掃描。
SLOP_SKIPPED = "G1 slopcheck：無相依清單或規則檔變更，略過。"
SLOP_SCANNED = ("✅ G1 快篩通過。", "⛔ G1 阻擋：", "⚠️ G1 無法完成檢查（網路/registry", "⚠️ G1 有控制未實測")


def parse_g1(text: str) -> G1Info:
    """PR 的 G1 job log → G1Info。已知漏洞、KEV、slopcheck 結果行都要剛好一行，否則 InputError。"""
    lines = log_lines(text)
    kev = _one(lines, r"KEV：檢查 \d+ 筆 grype 結果，命中 (\d+) 筆", "G1 job 的 KEV 命中")
    skipped = [ln for ln in lines if SLOP_SKIPPED in ln]
    scanned = [ln for ln in lines if any(ln.lstrip().startswith(x) for x in SLOP_SCANNED)]
    if len(skipped) + len(scanned) != 1:
        raise InputError(f"G1 job 的 slopcheck 結果行應剛好一行（略過 {len(skipped)} 行、有掃描 {len(scanned)} 行）")
    return G1Info(parse_known_vulns(text, "G1 job"), kev, bool(skipped))


def _one(lines: list[str], pattern: str, what: str) -> int:
    hit = [int(m[1]) for ln in lines if (m := re.search(pattern, ln))]
    if len(hit) != 1:
        raise InputError(f"{what}那行應剛好一行（找到 {len(hit)} 行）")
    return hit[0]


# 清單格式的產生端是 scripts/sarif_notifications.py（LIST_HEADER、LIST_ITEM 與 list_lines）。compare_ci 只用標準函式庫、
# 以 python3 -I 單獨執行，所以照抄而不 import；產生端改格式時，這裡讀不到清單 → InputError（exit 2），不會默默放行。
_NOTE_HEAD, _NOTE_ROW = "工具通知清單", "工具通知"
# 規則 ID 帶著 semgrep 設定檔的目錄前綴，兩邊不同：registry 規則集是 runner 的暫存路徑（__w._temp.semgrep-rules.…），
# 自訂規則 PR 是 _trusted/config/semgrep/…、nightly 是 config/semgrep/…。比對前都去掉
_RULE_PREFIX = re.compile(r"^(?:.*semgrep-rules\.|(?:.*\.)?config\.semgrep\.)")


def parse_tool_notifications(text: str, tool: str = "semgrep") -> collections.Counter:
    """job log 裡的工具通知清單（scripts/sarif_notifications.py 的格式，#456）→ Counter{(種類, 規則, 檔案): 則數}。
    規則去掉 runner 的暫存路徑前綴。表頭缺席、出現不只一次、寫「無法讀取」、則數和實際行數不符、欄位不足 → InputError。"""
    lines = [ln.split("\t") for ln in log_lines(text)]
    heads = [f for f in lines if len(f) == 3 and f[0] == _NOTE_HEAD and f[1] == tool]
    if len(heads) != 1:
        raise InputError(f"log 裡 {tool} 的工具通知清單表頭應剛好一行（找到 {len(heads)} 行）")
    if not heads[0][2].isdigit():
        raise InputError(f"{tool} 的工具通知清單無法讀取：{heads[0][2]}")
    rows = [f for f in lines if f[:2] == [_NOTE_ROW, tool]]
    if any(len(f) != 6 for f in rows):
        raise InputError(f"{tool} 的工具通知有一行欄位數不對（應為 6）")
    if len(rows) != int(heads[0][2]):
        raise InputError(f"{tool} 的工具通知清單表頭寫 {heads[0][2]} 則，實際 {len(rows)} 行")
    return collections.Counter((kind, _RULE_PREFIX.sub("", rule), path) for _, _, _, kind, rule, path in rows)


def parse_known_vulns(text: str, where: str = "nightly 的 G1 job") -> int:
    """G1 job log（PR 或 nightly）→ 已知漏洞（非 KEV）筆數；不是剛好一行 → InputError。"""
    return _one(log_lines(text), r"已知漏洞（非 KEV[^）]*）：(\d+) 筆", f"{where}的已知漏洞（非 KEV）")


# ---------------------------------------------------------------- 純函式：完成判斷與比對
def bucket(state: str) -> str:
    """check 的狀態或結論 → gh pr checks 的分類：pass／skipping／fail／cancel／pending。不認得的結論算 fail。"""
    s = state.lower()
    if s == "success":
        return "pass"
    if s in ("neutral", "skipped"):
        return "skipping"
    if s == "cancelled":
        return "cancel"
    if s in ("queued", "in_progress", "pending", "waiting", "requested", "expected"):
        return "pending"
    return "fail"


def incomplete_reason(side: dict) -> str | None:
    """side 的 CI 還沒結束 → 原因；結束了 → None。
    side["checks"]：[{name, source, state}]；side["runs"]：[{name, status, jobs}]（jobs 是該 run 的 job 數）。"""
    pending = sorted(c["name"] for c in side["checks"] if bucket(c["state"]) == "pending")
    if pending:
        return f"{len(pending)} 個 check 還沒結束（{'、'.join(pending)}）"
    running = sorted(r["name"] for r in side["runs"] if r["status"] != "completed")
    if running:
        return f"workflow run 還沒結束（{'、'.join(running)}）"
    jobs = sum(r["jobs"] for r in side["runs"])
    got = sum(c["source"] == ACTIONS for c in side["checks"])
    if not side["checks"] or got < jobs:
        return f"github-actions 的 check 只回報 {got} 個，少於 workflow run 的 {jobs} 個 job"
    return None


ACTIONS = "github-actions"
DEPENDABOT_CHECK = ("dependabot", ".github/dependabot.yml")
# pr-base-changed.yml 的 check（#368）：job 名稱依事件決定（「目標分支一致性」或帶括號後綴的內文變更變體），
# 每次 open／push／reopen／改內文都會多一次，基準 PR 可能沒有、也可能有好幾次。只要都是 pass／skipping 就屬預期內；
# failure（目標分支改了、pr-gates 結果作廢）由下面「是 fail／cancel」那一段照實列出
BASE_CHANGED_PREFIX = "目標分支一致性"
SOURCE_NOTE = {"github-advanced-security": "code scanning：各 job 上傳的 SARIF", "dependabot": "Dependabot 設定驗證",
               "commit status": "commit status API"}
BUCKETS = ("pass", "skipping", "fail", "cancel", "pending")


class Report(NamedTuple):
    lines: list       # 各節的輸出
    expected: list    # 預期內的差異
    unexplained: list # 需要說明的差異


class _Acc(NamedTuple):
    """各節共用的輸出累積器。"""
    out: list
    expected: list
    unexplained: list


def compare(pr: dict, base: dict, nightly: dict) -> Report:
    """pr、base：{"number", "checks", "logs": {"summary", "validate", "g1"[, "validate_trusted"]}}；
    nightly：{"date", "same_day", "run_id", "g1_log", "semgrep_log"}。log 解析失敗 → InputError
    （PR 的 summary 與 nightly 的 semgrep 全量 job 讀不到工具通知清單也是，#456）。"""
    acc = _Acc([], [], [])
    P, B = f"#{pr['number']}", f"#{base['number']}"
    _compare_checks(acc, P, pr["checks"], B, base["checks"])
    pg, bg = parse_g1(pr["logs"]["g1"]), parse_g1(base["logs"]["g1"])
    nightly_known = parse_known_vulns(nightly["g1_log"])
    notes = _g3_notes(pr, base, nightly)
    _compare_gate_tables(acc, P, parse_gate_table(pr["logs"]["summary"]), pg,
                         B, parse_gate_table(base["logs"]["summary"]), bg, nightly, nightly_known, notes)
    _compare_g3_notes(acc, P, B, notes, nightly)
    pt3, bt3 = parse_gate_table(pr["logs"]["summary"]).get("G3"), parse_gate_table(base["logs"]["summary"]).get("G3")
    g3_explained = bool(pt3 and bt3 and pt3 != bt3 and notes.explain_g3_rows(pt3, bt3))
    _compare_hypothetical(acc, P, parse_hypothetical(pr["logs"]["summary"]), B, parse_hypothetical(base["logs"]["summary"]),
                          g3_explained)
    _compare_g1(acc, P, pg, B, bg, nightly, nightly_known)
    _compare_validate(acc, P, parse_validate(pr["logs"]["validate"], pr["logs"].get("validate_trusted")),
                      B, parse_validate(base["logs"]["validate"], base["logs"].get("validate_trusted")))
    acc.out.append("## 結論")
    acc.out.append("- 預期內：" + ("無" if not acc.expected else ""))
    acc.out.extend(f"  - {x}" for x in acc.expected)
    acc.out.append("- 需要說明：" + ("無" if not acc.unexplained else ""))
    acc.out.extend(f"  - {x}" for x in acc.unexplained)
    return Report(*acc)


def _compare_checks(acc: _Acc, P: str, pr_checks: list, B: str, base_checks: list) -> None:
    """各狀態數量、不是 workflow 產生的 check；以（來源, 名稱）為單位比對結果的多重集合，同名的 check 也逐個算。"""
    acc.out.append(f"## check（{P} 對 基準 {B}）")
    groups = {}
    for who, checks in ((P, pr_checks), (B, base_checks)):
        n = collections.Counter(bucket(c["state"]) for c in checks)
        acc.out.append(f"- {who}：" + "、".join(f"{k} {n[k]}" for k in BUCKETS if k in n))
        others = collections.defaultdict(list)
        for c in checks:
            if c["source"] != ACTIONS:
                others[c["source"]].append(c["name"])
        acc.out.append(f"  不是 workflow 產生的：" + ("無" if not others else "；".join(
            f"{src}（{SOURCE_NOTE.get(src, '來源不明')}）{len(v)} 個：{'、'.join(sorted(v))}" for src, v in sorted(others.items()))))
        g = collections.defaultdict(collections.Counter)
        for c in checks:
            g[(c["source"], c["name"])][bucket(c["state"])] += 1
        groups[who] = g
    for ident in sorted(set(groups[P]) | set(groups[B])):
        a, b = groups[P].get(ident, collections.Counter()), groups[B].get(ident, collections.Counter())
        if a == b:
            continue
        name = f"{ident[1]}（{ident[0]}）"
        if ident[0] == ACTIONS and ident[1].startswith(BASE_CHANGED_PREFIX) \
                and not any(k in c for c in (a, b) for k in ("fail", "cancel", "pending")):
            acc.expected.append(f"check {name} 的有無或次數不同（依 PR 的事件次數產生，#368）")
            continue
        if not a or not b:
            msg = f"check {name} 只在 {P if a else B}"
            if ident == DEPENDABOT_CHECK:
                acc.expected.append(msg + "（GitHub 在 PR 改到 .github/dependabot.yml 時才建立）")
            else:
                acc.unexplained.append(msg)
        else:
            show = lambda c: "、".join(f"{k} {c[k]}" for k in BUCKETS if c[k])
            acc.unexplained.append(f"check {name} 結果或個數不同：{B} {show(b)} → {P} {show(a)}")
    for c in pr_checks:
        if bucket(c["state"]) in ("fail", "cancel"):
            acc.unexplained.append(f"{P} 的 check {c['name']}（{c['source']}）是 {c['state']}")


def _excess_over(notes: collections.Counter, nightly: collections.Counter) -> list[tuple]:
    """多重集合：notes 的某一組（種類, 規則, 檔案）比 nightly 多出來的 → [(組, 則數, nightly 則數)]。
    沒有檔案的那一組（其他通知、沒有 location）一律算多出來：nightly 也有一則沒有檔案的通知時，配對不出是不是同一件事。"""
    return [(k, n, nightly.get(k, 0)) for k, n in sorted(notes.items()) if n > nightly.get(k, 0) or not k[2]]


class _G3Notes(NamedTuple):
    """semgrep 的工具通知（#456）：Counter{(種類, 規則, 檔案): 則數}。基準 PR 的清單讀不到時 base 是空的、base_error 寫原因。"""
    pr: collections.Counter
    base: collections.Counter
    base_error: str | None
    nightly: collections.Counter

    def explain_g3_rows(self, pr_row: list, base_row: list) -> bool:
        """G3 列的差異只來自 nightly 裡的工具剖析失敗：blocking、advisory 相同，兩邊的列都由各自的清單解釋，
        兩邊的清單都沒有超出 nightly。基準的清單讀不到 → 不算。"""
        return (self.base_error is None and pr_row[1:3] == base_row[1:3]
                and _g3_row_explained(pr_row, self.pr) and _g3_row_explained(base_row, self.base)
                and not _excess_over(self.pr, self.nightly) and not _excess_over(self.base, self.nightly))


def _g3_notes(pr: dict, base: dict, nightly: dict) -> _G3Notes:
    """PR 與 nightly 的清單讀不到 → InputError；基準 PR 的清單讀不到（例如 #462 之前的受信任樹沒有印清單）不算無法比對，
    G3 列有差異時照舊列為需要說明，原因印在 G3 那一節。"""
    try:
        base_notes, base_error = parse_tool_notifications(base["logs"]["summary"]), None
    except InputError as e:
        base_notes, base_error = collections.Counter(), str(e)
    return _G3Notes(parse_tool_notifications(pr["logs"]["summary"]), base_notes, base_error,
                    parse_tool_notifications(nightly["semgrep_log"]))


# G3 列的說明：前半是 scripts/sarif_notifications.py 的 summarize（「N 則工具執行通知（…）；其中 M 則是工具剖析失敗」），
# 後半是 scripts/sarif_gate.py 的未實測控制（「<控制> 未實測（負責工具未完成：semgrep）」）。措辭改了就不會符合 → 需要說明
_G3_PARSE_ROW = re.compile(r"semgrep：semgrep\.sarif 回報工具執行未成功：(\d+) 則工具執行通知（(?:(?!）；).)+）；"
                           r"其中 (\d+) 則是工具剖析失敗(?:；[^；]+ 未實測（負責工具未完成：semgrep）)*")


def _g3_row_explained(cells: list, notes) -> bool:
    """G3 列只由 semgrep 的工具剖析失敗造成（#456）：pass 且沒有通知，或 incomplete 且說明只有「N 則工具執行通知、其中 N 則
    是工具剖析失敗」加上 semgrep 負責的未實測控制，N 等於清單的則數。"""
    if len(cells) != 4:
        return False
    total = sum(notes.values())
    if cells[0] == "`pass`" and not cells[3] and total == 0:
        return True
    m = _G3_PARSE_ROW.fullmatch(cells[3])
    return cells[0] == "`incomplete`" and bool(m) and int(m[1]) == int(m[2]) == total > 0


def _compare_g3_notes(acc: _Acc, P: str, B: str, notes: _G3Notes, nightly: dict) -> None:
    """PR 的 semgrep 工具通知和 main nightly 的全量清單比對（多重集合）：多出來的逐筆列為需要說明。"""
    acc.out.append(f"## G3 工具剖析失敗（semgrep 工具通知，和 main nightly run {nightly['run_id']} 比對）")
    acc.out.append(f"- {P}：{sum(notes.pr.values())} 則；nightly：{sum(notes.nightly.values())} 則")
    if notes.base_error:
        acc.out.append(f"- {B}（基準）的清單讀不到：{notes.base_error}；G3 列有差異時列為需要說明")
    extra = _excess_over(notes.pr, notes.nightly)
    for (kind, rule, path), n, m in extra:
        where = path or "（沒有檔案，無法和 nightly 配對）"
        acc.unexplained.append(f"{P} 的 G3 工具通知不在 nightly 裡：{kind}／{rule or '（無規則）'}／{where}（{P} {n} 則、nightly {m} 則）")
    if notes.pr and not extra:
        acc.expected.append(f"G3 的 {sum(notes.pr.values())} 則工具通知都在 {nightly['date']} 的 nightly（run {nightly['run_id']}）"
                            "的清單裡（semgrep 1.179 的工具剖析失敗，#456、#461）")


def _compare_gate_tables(acc: _Acc, P: str, pt: dict, pg: G1Info, B: str, bt: dict, bg: G1Info,
                         nightly: dict, nightly_known: int, notes: _G3Notes) -> None:
    acc.out.append("## 閘門表格（| 閘門 | 狀態 | blocking | advisory | 說明 |）")
    for who, t in ((P, pt), (B, bt)):
        acc.out.append(f"- {who}：")
        acc.out.extend(f"  | {g} | " + " | ".join(cells) + " |" for g, cells in t.items())
    for g in sorted(set(pt) | set(bt)):
        a, b = pt.get(g), bt.get(g)
        if a is None or b is None:
            acc.unexplained.append(f"閘門 {g} 只在 {P if a else B} 的表格裡")
        elif a != b and g == "G3" and notes.explain_g3_rows(a, b):
            acc.expected.append(f"閘門 G3 的列不同（{B} {b[0]} → {P} {a[0]}）：只差在 semgrep 的工具剖析失敗，"
                                "兩邊的工具通知都在 nightly 的清單裡")
        elif a != b and (g != "G1" or len(a) != 4 or len(b) != 4):
            acc.unexplained.append(f"閘門 {g} 的列不同：{B} {b} → {P} {a}")
        elif a != b:
            _compare_g1_row(acc, (P, a, pg), (B, b, bg), nightly, nightly_known)


# 假設判定裡 G3 incomplete 的那一句（gate_verdict 的措辭）：G3 列的差異已歸為預期內時，這一句的有無是同一件事（#456）
_HYPO_G3_CLAUSE = re.compile(r"；G3 incomplete 依政策只報告（[^（）]*）|(?<=（)G3 incomplete 依政策只報告（[^（）]*）；?")


def _compare_hypothetical(acc: _Acc, P: str, ph: Hypothetical, B: str, bh: Hypothetical, g3_explained: bool = False) -> None:
    """假設判定（#334）：shadow 觀察期要數的就是這一行，兩邊都輸出。只有 PR 有（基準的受信任樹在 #334 之前），
    或 PR 已是 enforce（不輸出假設判定）→ 預期內；其餘不同 → 需要說明。"""
    pa, pmode, ba = ph.line, ph.mode, bh.line
    acc.out.append("## 假設判定（shadow 下 enforce 會怎麼判，#334）")
    acc.out.extend(f"- {who}：{h or '無'}" for who, h in ((P, pa), (B, ba)))
    if pa == ba:
        return
    if pa and not ba:
        acc.expected.append(f"假設判定只在 {P}：{B} 的 summary 沒有這一行（#334 之前的受信任樹）")
    elif not pa and pmode == "enforce":
        acc.expected.append(f"假設判定只在 {B}：{P} 的模式是 enforce，不輸出假設判定")
    elif not pa:
        acc.unexplained.append(f"{P} 的 summary 沒有假設判定（{B} 有）")
    elif g3_explained and _HYPO_G3_CLAUSE.sub("", pa) == _HYPO_G3_CLAUSE.sub("", ba):
        acc.expected.append("假設判定只差在 G3 incomplete 那一句：和上面已歸為預期內的 G3 列是同一個差異")
    else:
        acc.unexplained.append(f"假設判定不同：{B}「{ba}」→ {P}「{pa}」")


def _compare_g1_row(acc: _Acc, pr_row: tuple, base_row: tuple, nightly: dict, nightly_known: int) -> None:
    """G1 列：advisory 的變化要和已知漏洞的變化一致、且 PR 的已知漏洞和 nightly 相同；allowlist 句只能出現在有掃描的那邊。"""
    (P, a, pg), (B, b, bg) = pr_row, base_row
    if a[:2] != b[:2]:
        acc.unexplained.append(f"G1 的狀態或 blocking 不同：{B} {b[:2]} → {P} {a[:2]}")
    if a[2] != b[2]:
        same_delta = a[2].isdigit() and b[2].isdigit() and int(a[2]) - int(b[2]) == pg.known - bg.known
        if pg.known == nightly_known and same_delta:
            acc.expected.append(f"G1 advisory {b[2]} → {a[2]}：已知漏洞筆數和 {nightly['date']} 的 nightly 相同（{nightly_known}）")
        else:
            acc.unexplained.append(f"G1 advisory {b[2]} → {a[2]}：和已知漏洞的變化（{bg.known} → {pg.known}）"
                                   f"或 nightly（{nightly_known}）對不上")
    (allow_a, rest_a), (allow_b, rest_b) = _note_parts(a[3]), _note_parts(b[3])
    if rest_a != rest_b:
        acc.unexplained.append(f"G1 說明不同（allowlist 句以外）：{B}「{b[3]}」→ {P}「{a[3]}」")
    elif allow_a != allow_b and allow_a and allow_b:
        acc.unexplained.append(f"G1 的 allowlist 句兩邊不同：{B}「{'；'.join(allow_b)}」→ {P}「{'；'.join(allow_a)}」")
    elif allow_a != allow_b:
        who, info = (P, pg) if allow_a else (B, bg)
        if not info.slop_skipped:
            acc.expected.append(f"G1 的 allowlist 句只在 {who}：那一邊的 slopcheck 有掃描（改到相依清單或規則檔，含 *.md；#210）")
        else:
            acc.unexplained.append(f"G1 的 allowlist 句只在 {who}，但那一邊的 slopcheck 略過了")


def _compare_g1(acc: _Acc, P: str, pg: G1Info, B: str, bg: G1Info, nightly: dict, nightly_known: int) -> None:
    acc.out.append("## G1")
    for who, x in ((P, pg), (B, bg)):
        acc.out.append(f"- {who}：已知漏洞（非 KEV）{x.known} 筆；KEV 命中 {x.kev_hits} 筆；slopcheck "
                       + ("略過（無相依清單或規則檔變更）" if x.slop_skipped else "有掃描"))
    day = nightly["date"] + ("" if nightly["same_day"] else "（PR 當天沒有已結束的 nightly，取之前最近的一次）")
    acc.out.append(f"- main nightly（{day}，run {nightly['run_id']}）：已知漏洞（非 KEV）{nightly_known} 筆")
    if pg.known != nightly_known:
        acc.unexplained.append(f"{P} 的 G1 已知漏洞 {pg.known} 筆，和 {nightly['date']} 的 nightly（{nightly_known} 筆）不同")
    if pg.kev_hits != bg.kev_hits:
        acc.unexplained.append(f"KEV 命中數不同：{B} {bg.kev_hits} → {P} {pg.kev_hits}")


def _compare_validate(acc: _Acc, P: str, pv: list, B: str, bv: list) -> None:
    acc.out.append("## validate（repo-validate 的三次執行）")
    for label, a, b in zip(VALIDATE_LABELS, pv, bv):
        acc.out.append(f"- {label}：{P} 通過 {a.passed}、警告 {a.warnings}、錯誤 {a.errors}；"
                       f"{B} 通過 {b.passed}、警告 {b.warnings}、錯誤 {b.errors}")
        acc.out.extend(f"  {P} {ln}" for ln in a.warn_lines + a.err_lines)
        if a.errors:
            acc.unexplained.append(f"validate {label}：{P} 有 {a.errors} 個錯誤")
        if a.warn_lines != b.warn_lines or a.warnings != b.warnings:
            acc.unexplained.append(f"validate {label} 的警告不同：{B} {list(b.warn_lines)} → {P} {list(a.warn_lines)}")


ALLOW_PREFIX = "忽略的 allowlist 條目"


def _note_parts(note: str) -> tuple[tuple, tuple]:
    """G1 說明欄 →（allowlist 句, 其他句）；句子以「；」分隔。"""
    parts = [p.strip() for p in note.split("；") if p.strip()]
    return tuple(p for p in parts if p.startswith(ALLOW_PREFIX)), tuple(p for p in parts if not p.startswith(ALLOW_PREFIX))


# ---------------------------------------------------------------- 取資料（gh）
@dataclass(frozen=True, order=True)
class GhVersion:
    major: int
    minor: int
    patch: int
    is_release: bool = True
    raw: str = field(default="", compare=False)


MIN_GH_VERSION = GhVersion(2, 97, 0, True, "2.97.0")
MIN_GH_TEXT = MIN_GH_VERSION.raw
_GH_VERSION_RE = re.compile(r"\Agh version ((\d+)\.(\d+)\.(\d+)(?:-([^\s+]+))?(?:\+\S+)?)(?:\s|\Z)")


def parse_gh_version(text: str) -> GhVersion:
    """解析 `gh --version` 首行 → GhVersion；SemVer 預發佈版（-rc1 等）排在同號正式版之前，無法判讀時拋 InputError。"""
    m = _GH_VERSION_RE.match(text or "")
    if not m:
        shown = (text or "").strip().splitlines()[:1]
        raw = shown[0][:80] if shown else "空輸出"
        raise InputError(f"無法判讀 gh 版本（收到 {raw!r}；需要 gh >= {MIN_GH_TEXT}，請升級 GitHub CLI）")
    return GhVersion(int(m[2]), int(m[3]), int(m[4]), is_release=m[5] is None, raw=m[1])


def check_gh_version(gh) -> None:
    """確認 gh >= 2.97.0（支援 gh api --allow-escape-sequences）；過舊則拋 InputError（#274）。"""
    ver = parse_gh_version(gh(["--version"]))
    if ver < MIN_GH_VERSION:
        raise InputError(
            f"gh 版本過舊（目前 {ver.raw}，需要 >= {MIN_GH_TEXT} 才支援 gh api --allow-escape-sequences）：請升級 gh 後再執行"
        )


def gh_runner(args: list[str]) -> str:
    try:
        r = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise InputError(f"無法執行 gh：{type(e).__name__}: {e}") from e
    if r.returncode != 0:
        raise InputError(f"gh {' '.join(args[:3])} 失敗（exit {r.returncode}）：{(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout


REPO = "repos/{owner}/{repo}"   # gh api 會代入目前 repo


def _jsonl(gh, path: str, jq: str) -> list[dict]:
    out = gh(["api", "--paginate", path, "--jq", jq])
    try:
        return [json.loads(ln) for ln in out.splitlines() if ln.strip()]
    except ValueError as e:
        raise InputError(f"{path}：回應無法解析") from e


def _job_log(gh, job_id) -> str:
    return gh(["api", "--allow-escape-sequences", f"{REPO}/actions/jobs/{job_id}/logs"])


def _pick_job(jobs: list[dict], prefix: str, where: str) -> dict:
    hit = [j for j in jobs if j["name"].startswith(prefix)]
    if len(hit) != 1:
        raise InputError(f"{where}：名稱以「{prefix}」開頭的 job 應剛好一個（找到 {len(hit)} 個）")
    return hit[0]


PR_GATES = ".github/workflows/pr-gates.yml"
JOB_SUMMARY, JOB_VALIDATE, JOB_G1 = "VibeSec Summary", "倉庫驗證", "G1 供應鏈"
JOB_VALIDATE_TRUSTED = "受信任驗證"   # #508 起受信任樹版的 validate 在這個 job；之前的 run 沒有它
NIGHTLY, JOB_NIGHTLY_G1, JOB_NIGHTLY_SEMGREP = "nightly-full.yml", "G1 全量供應鏈", "Semgrep 全量"


def _jobs(gh, run_id) -> list[dict]:
    return _jsonl(gh, f"{REPO}/actions/runs/{run_id}/jobs?per_page=100", ".jobs[] | {id, name, status}")


def fetch_side(gh, number: int) -> dict:
    """一個 PR 的 head、check、workflow run（含 job 清單與 job 數）。log 另由 fetch_logs 取。"""
    head = gh(["api", f"{REPO}/pulls/{number}", "--jq", ".head.sha"]).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise InputError(f"#{number}：取不到 head SHA")
    checks = [{"name": c["name"], "source": c["app"] or "?",
               "state": (c["conclusion"] if c["status"] == "completed" else c["status"]) or "?"}
              for c in _jsonl(gh, f"{REPO}/commits/{head}/check-runs?per_page=100",
                              ".check_runs[] | {name, status, conclusion, app: .app.slug}")]
    checks += [{"name": s["context"], "source": "commit status", "state": s["state"]}
               for s in _jsonl(gh, f"{REPO}/commits/{head}/status?per_page=100", ".statuses[] | {context, state}")]
    runs = _jsonl(gh, f"{REPO}/actions/runs?head_sha={head}&per_page=100",
                  ".workflow_runs[] | {id, name, path, event, status, created_at}")
    if not runs:
        raise InputError(f"#{number}：head {head[:7]} 找不到任何 workflow run")
    for r in runs:
        r["job_list"] = _jobs(gh, r["id"])
        r["jobs"] = len(r["job_list"])
    return {"number": number, "head": head, "checks": checks, "runs": runs}


def fetch_logs(gh, side: dict) -> dict:
    """side 加上最近一次 pr-gates（pull_request）run 的建立時間，以及 Summary、repo-validate、G1 三個 job 的 log；
    有受信任驗證 job（#508）時再加它的 log。"""
    number, head = side["number"], side["head"]
    gates = sorted((r for r in side["runs"] if r["path"].startswith(PR_GATES) and r["event"] == "pull_request"),
                   key=lambda r: r["created_at"])
    if not gates:
        raise InputError(f"#{number}：head {head[:7]} 找不到 pr-gates 的 pull_request run")
    g = gates[-1]
    where = f"#{number} pr-gates run {g['id']}"
    side["gates_created"] = g["created_at"]
    side["logs"] = {key: _job_log(gh, _pick_job(g["job_list"], prefix, where)["id"])
                    for key, prefix in (("summary", JOB_SUMMARY), ("validate", JOB_VALIDATE), ("g1", JOB_G1))}
    if any(j["name"].startswith(JOB_VALIDATE_TRUSTED) for j in g["job_list"]):
        side["logs"]["validate_trusted"] = _job_log(gh, _pick_job(g["job_list"], JOB_VALIDATE_TRUSTED, where)["id"])
    return side


def fetch_nightly(gh, when: str) -> dict:
    """PR 的 pr-gates run 建立時間（ISO）→ 同一天（UTC）main 最近一次 nightly；那天沒有 → 那之前最近的一次。"""
    day = when[:10]
    runs = _jsonl(gh, f"{REPO}/actions/workflows/{NIGHTLY}/runs?branch=main&per_page=30",
                  ".workflow_runs[] | {id, created_at, status}")
    done = [r for r in runs if r["status"] == "completed"]
    same = [r for r in done if r["created_at"][:10] == day]
    before = [r for r in done if r["created_at"][:10] < day]
    pick = max(same, key=lambda r: r["created_at"]) if same else max(before, key=lambda r: r["created_at"], default=None)
    if pick is None:
        raise InputError(f"找不到 {day} 或之前已結束的 main nightly")
    jobs, where = _jobs(gh, pick["id"]), f"nightly run {pick['id']}"
    g1, semgrep = _pick_job(jobs, JOB_NIGHTLY_G1, where), _pick_job(jobs, JOB_NIGHTLY_SEMGREP, where)
    return {"date": pick["created_at"][:10], "same_day": bool(same), "run_id": pick["id"],
            "g1_log": _job_log(gh, g1["id"]), "semgrep_log": _job_log(gh, semgrep["id"])}


def main(argv: list[str], *, gh=gh_runner) -> int:
    """gh 只給 selftest 注入。"""
    if len(argv) != 3 or argv[1] != "--baseline" or not all(a.isdigit() for a in (argv[0], argv[2])):
        print(__doc__.strip(), file=sys.stderr)
        return 4
    pr_n, base_n = int(argv[0]), int(argv[2])
    try:
        check_gh_version(gh)
        sides = []
        for label, n in (("", pr_n), ("基準 PR ", base_n)):   # 先判斷 PR 完成了沒：未完成就不取基準與 log
            side = fetch_side(gh, n)
            if why := incomplete_reason(side):
                print(f"{label}#{n} 的 CI 未完成：{why}；不比對。")
                return 2
            sides.append(fetch_logs(gh, side))
        pr, base = sides
        rep = compare(pr, base, fetch_nightly(gh, pr["gates_created"]))
    except InputError as e:
        print(f"無法比對：{e}")
        return 2
    print("\n".join(rep.lines))
    return 1 if rep.unexplained else 0


# ---------------------------------------------------------------- selftest（不連網）
def _fx_log(*lines: str) -> str:
    """fixture：每行加上 Actions 的時間戳，部分行加 ANSI 色碼（和 gh api --allow-escape-sequences 拿到的一樣）。"""
    return "\n".join(f"2026-11-01T08:18:{i % 60:02d}.1234567Z {ln}" for i, ln in enumerate(lines))


ALLOW = "忽略的 allowlist 條目：requests：已於 2026-10-16 過期"
G4_NOTE = "G4 LLM 審查未在 CI 執行"


HYPO_OK = "**假設為 enforce**：exit 0（沒有 blocking 發現）"


def _fx_notes(tool="semgrep", rows=(), count=None) -> list[str]:
    """sarif_notifications 的工具通知清單（#456）：rows 是（種類, 規則, 檔案）；count 覆寫表頭的則數（測試則數不符用）。"""
    head = str(len(rows) if count is None else count)
    return ["\t".join(("工具通知清單", tool, head))] + ["\t".join(("工具通知", tool, "warning", *r)) for r in rows]


def _fx_summary(g1_adv=92, g1_note=ALLOW, g2="`pass` | 0 | 0 |  ", dup=True, mode="shadow", hypo=None,
                g3="`pass` | 0 | 0 |  ", notes=()) -> str:
    """hypo：假設判定那一行（#334；None＝沒有這一行，例如 #334 之前的受信任樹）。dup 時連同表格重複出現（cat 進 step summary）。
    notes：semgrep 的工具通知（#456）；清單印在表格之前（sarif_gate 在推導 G2／G3 的步驟印出）。"""
    rows = [f"| G1 | `pass` | 0 | {g1_adv} | {g1_note} |", f"| G2 | {g2} |", f"| G3 | {g3} |",
            f"| G4 | `incomplete` | 0 | 0 | {G4_NOTE} |"]
    tail = ["**判定：不阻擋**（shadow 只報告）"] + ([hypo] if hypo else [])
    return _fx_log(*_fx_notes("gitleaks"), *_fx_notes("semgrep", notes), *_fx_notes("checkov"),
                   "# VibeSec 閘門狀態", "", f"模式：`{mode}`", "", "| 閘門 | 狀態 | blocking | advisory | 說明 |",
                   "|---|---|---|---|---|", *rows, "", *tail, *((rows + tail) if dup else []))


WARN_TRIFECTA = "  WARN docs/threat-model.yaml：vibesec.g0.lethal-trifecta-open（advisory，例外）"
WARN_G4 = "  WARN vibesec.yaml（mode: enforce）：enforce 下 G4 未完成不擋 merge"


def _fx_validate(runs=((1, 0), (1, 0), (2, 0)), extra_warn=None) -> str:
    out = ["##[group]Run python3 scripts/validate.py", "\x1b[36;1mpython3 scripts/validate.py\x1b[0m", "##[endgroup]"]
    for i, (w, e) in enumerate(runs):
        out.append(f"通過 378 項；警告 {w}；錯誤 {e}")
        warns = ([WARN_G4] if i == 2 else []) + [WARN_TRIFECTA]
        if extra_warn and i == 0:
            warns = [extra_warn] + warns[1:]
        out += warns[:w] + [f"  ERR scripts/x.py：錯誤 {k}" for k in range(e)]
        out.append(f"##[group]Run 下一步 {i}")
    return _fx_log(*out)


def _fx_g1(known=92, kev=0, skipped=False) -> str:
    return _fx_log("##[group]Run # 與 pre-commit 共用同一支腳本", "##[endgroup]",
                   "G1 slopcheck：無相依清單或規則檔變更，略過。" if skipped else "✅ G1 快篩通過。",
                   "KEV feed：cisa（dateReleased 2026-10-30T17:02:45Z，1766 筆）",
                   f"\x1b[0m已知漏洞（非 KEV，advisory）：{known} 筆", f"KEV：檢查 102 筆 grype 結果，命中 {kev} 筆")


def _fx_checks(extra=(), drop=(), change=None) -> list[dict]:
    names = [("VibeSec Summary", "github-actions", "success"), ("G1 供應鏈與 Slopsquatting", "github-actions", "success"),
             ("倉庫驗證（validate.py）", "github-actions", "success"), ("Analyze (python)", "github-actions", "success"),
             ("grype", "github-advanced-security", "neutral"), ("CodeQL", "github-advanced-security", "success")]
    out = [{"name": n, "source": s, "state": (change or {}).get(n, st)} for n, s, st in names if n not in drop]
    return out + [{"name": n, "source": s, "state": st} for n, s, st in extra]


DEPENDABOT = (".github/dependabot.yml", "dependabot", "success")


def _fx_side(number=250, checks=None, **logs) -> dict:
    return {"number": number, "checks": _fx_checks() if checks is None else checks,
            "logs": {"summary": logs.get("summary", _fx_summary()), "validate": logs.get("validate", _fx_validate()),
                     "g1": logs.get("g1", _fx_g1())}}


def _fx_nightly(known=92, notes=()) -> dict:
    return {"date": "2026-11-01", "same_day": True, "run_id": 1,
            "g1_log": _fx_log("##[group]Run grype", f"已知漏洞（非 KEV，advisory）：{known} 筆"),
            "semgrep_log": _fx_log("##[group]Run semgrep", *_fx_notes("semgrep", notes))}


def selftest() -> list[str]:
    fails: list[str] = []

    def check(label, fn):
        try:
            msg = fn()
        except Exception as e:   # 紅燈要是 FAIL，不是崩潰
            msg = f"拋出例外 {type(e).__name__}：{e}"
        if msg:
            fails.append(f"{label}：{msg}")

    # ---- log 解析
    def t_strip():
        got = log_lines("2026-11-01T08:18:16.9640920Z \x1b[36;1mpython3 x\x1b[0m\r\n2026-11-01T08:18:17Z 通過")
        return None if got == ["python3 x", "通過"] else f"得到 {got}"
    check("log_lines 去掉時間戳與 ANSI 色碼", t_strip)

    def t_table():
        got = parse_gate_table(_fx_summary())
        want = {"G1": ["`pass`", "0", "92", ALLOW], "G2": ["`pass`", "0", "0", ""], "G3": ["`pass`", "0", "0", ""],
                "G4": ["`incomplete`", "0", "0", G4_NOTE]}
        return None if got == want else f"得到 {got}"
    check("閘門表格：逐列解析、重複列只算一次、表頭不算", t_table)

    def t_table_bad():
        bad = []
        for label, text in (("沒有表格", _fx_log("# VibeSec 閘門狀態")),
                            ("同一閘門兩種列", _fx_summary() + "\n" + _fx_log("| G2 | `fail` | 1 | 0 |  |"))):
            try:
                parse_gate_table(text)
                bad.append(label)
            except InputError:
                pass
        return f"應 InputError：{bad}" if bad else None
    check("閘門表格：沒有表格、同一閘門兩種列 → 無法比對", t_table_bad)

    def t_validate():
        got = parse_validate(_fx_validate(runs=((1, 0), (1, 0), (2, 1))))
        if [(r.warnings, r.errors) for r in got] != [(1, 0), (1, 0), (2, 1)]:
            return f"三次的警告、錯誤數不對：{got}"
        if got[2].warn_lines != (WARN_G4.strip(), WARN_TRIFECTA.strip()) or got[0].warn_lines != (WARN_TRIFECTA.strip(),):
            return f"警告內容要分到各自那一次：{[r.warn_lines for r in got]}"
        if got[2].err_lines != ("ERR scripts/x.py：錯誤 0",):
            return f"錯誤內容：{got[2].err_lines}"
        return None
    check("validate：三次執行各自的錯誤數、警告數與內容", t_validate)

    def t_validate_bad():
        two = _fx_log("通過 378 項；警告 1；錯誤 0", "通過 378 項；警告 1；錯誤 0")
        try:
            parse_validate(two)
            return "只有兩行摘要應 InputError"
        except InputError:
            return None
    check("validate：摘要行不是三行 → 無法比對", t_validate_bad)

    def t_validate_split():
        own = _fx_log("通過 378 項；警告 1；錯誤 0", "##[group]Run x", "通過 379 項；警告 2；錯誤 0")
        tr = _fx_log("通過 377 項；警告 1；錯誤 3")
        got = parse_validate(own, tr)
        if [(r.passed, r.errors) for r in got] != [(378, 0), (377, 3), (379, 0)]:
            return f"順序應為 PR 版、受信任樹版、enforce 副本：{got}"
        bad = []
        for label, a, b in (("PR job 三行", _fx_validate(), tr), ("受信任 job 兩行", own, own), ("受信任 job 零行", own, "")):
            try:
                parse_validate(a, b)
                bad.append(label)
            except InputError:
                pass
        return f"應 InputError：{bad}" if bad else None
    check("validate：受信任樹版在獨立 job（#508）→ 依序組回三次；行數不對 → 無法比對", t_validate_split)

    def t_g1():
        a, b = parse_g1(_fx_g1()), parse_g1(_fx_g1(known=7, kev=1, skipped=True))
        if a != G1Info(92, 0, False) or b != G1Info(7, 1, True):
            return f"得到 {a}、{b}"
        try:
            parse_g1(_fx_log("✅ G1 快篩通過。"))
            return "缺已知漏洞行應 InputError"
        except InputError:
            pass
        if parse_known_vulns(_fx_nightly(91)["g1_log"]) != 91:
            return "nightly 筆數"
        try:
            parse_known_vulns(_fx_log("沒有"))
            return "nightly 缺行應 InputError"
        except InputError:
            return None
    check("G1：已知漏洞、KEV 命中、slopcheck 略過；nightly 筆數", t_g1)

    def t_slop_evidence():   # 有掃描要有正面證據：措辭改了、兩種行都找不到 → 無法比對，不推定為有掃描（fail-closed）
        base = _fx_g1().replace("✅ G1 快篩通過。", "{}")
        bad = []
        for label, line in (("兩種都沒有", "G1 快篩：完成"), ("兩種都有", "✅ G1 快篩通過。\n" + SLOP_SKIPPED)):
            try:
                parse_g1(base.replace("{}", line))
                bad.append(label)
            except InputError:
                pass
        for line in ("⛔ G1 阻擋：1 筆 blocking 供應鏈發現。", "⚠️ G1 有控制未實測 → incomplete，絕不視為通過：x"):
            if parse_g1(base.replace("{}", line)).slop_skipped is not False:
                bad.append(f"{line[:8]} 應算有掃描")
        return f"{bad}" if bad else None
    check("G1：slopcheck 是否掃描要有正面證據", t_slop_evidence)

    # ---- 完成判斷
    def t_incomplete():
        done = {"checks": _fx_checks(), "runs": [{"name": "VibeSec PR Gates", "status": "completed", "jobs": 3},
                                                 {"name": "CodeQL", "status": "completed", "jobs": 1}]}
        if incomplete_reason(done) is not None:
            return f"全部結束應 None（得到 {incomplete_reason(done)}）"
        cases = {
            "check 還在跑": {**done, "checks": _fx_checks(change={"CodeQL": "in_progress"})},
            "commit status pending": {**done, "checks": _fx_checks(extra=[("ci/x", "commit status", "pending")])},
            "run 還沒結束": {**done, "runs": done["runs"][:1] + [{"name": "CodeQL", "status": "queued", "jobs": 0}]},
            "github-actions check 少於 job 數": {**done, "checks": _fx_checks(drop=("VibeSec Summary",))},
            "沒有任何 check": {**done, "checks": []},
        }
        bad = [k for k, v in cases.items() if not incomplete_reason(v)]
        return f"應判為未完成：{bad}" if bad else None
    check("CI 未完成：check／status／run 未結束、check 數少於 job 數", t_incomplete)

    def t_bucket():
        want = {"success": "pass", "neutral": "skipping", "skipped": "skipping", "failure": "fail", "timed_out": "fail",
                "action_required": "fail", "error": "fail", "cancelled": "cancel", "in_progress": "pending",
                "queued": "pending", "pending": "pending"}
        bad = {k: bucket(k) for k, v in want.items() if bucket(k) != v}
        return f"{bad}" if bad else None
    check("check 狀態分類同 gh pr checks", t_bucket)

    # ---- 比對與分類
    def cls(pr, base, nightly=None):
        rep = compare(pr, base, nightly or _fx_nightly())
        return rep, len(rep.expected), len(rep.unexplained)

    def t_same():
        rep, e, u = cls(_fx_side(), _fx_side(249))
        text = "\n".join(rep.lines)
        miss = [w for w in ("pass 5", "skipping 1", "github-advanced-security", "| G1 |", "已知漏洞（非 KEV）", "nightly",
                            "PR 版", "受信任樹版", "enforce 副本", WARN_G4.strip()) if w not in text]
        if (e, u) != (0, 0):
            return f"完全相同應沒有差異（預期內 {rep.expected}、需要說明 {rep.unexplained}）"
        return f"輸出缺少：{miss}" if miss else None
    check("完全相同：0 項差異；輸出含各節", t_same)

    # ---- 假設判定（#334）：輸出兩邊那一行；只有 PR 有（基準在 #334 之前）算預期內，其餘差異都要說明
    HYPO_BLOCK = "**假設為 enforce**：exit 2 — G1 incomplete（政策：enforce 下未完成也擋）"

    def t_hypo():
        bad = []
        for label, pr_kw, base_kw, want in (
                ("兩邊相同", {"hypo": HYPO_OK}, {"hypo": HYPO_OK}, (0, 0)),
                ("兩邊都沒有", {}, {}, (0, 0)),
                ("只有 PR 有", {"hypo": HYPO_BLOCK}, {}, (1, 0)),
                ("只有基準有", {}, {"hypo": HYPO_OK}, (0, 1)),
                ("PR 為 enforce 且沒有、基準有", {"mode": "enforce"}, {"hypo": HYPO_OK}, (1, 0)),
                ("兩邊不同", {"hypo": HYPO_BLOCK}, {"hypo": HYPO_OK}, (0, 1))):
            rep, e, u = cls(_fx_side(summary=_fx_summary(**pr_kw)), _fx_side(249, summary=_fx_summary(**base_kw)))
            text = "\n".join(rep.lines)
            shown = all(h in text for h in (pr_kw.get("hypo"), base_kw.get("hypo")) if h) and "## 假設判定" in text
            if (e, u) != want or not shown:
                bad.append(f"{label}：應為 預期內 {want[0]}、需要說明 {want[1]} 並輸出兩邊（得到 {e}、{u}；{rep.expected}{rep.unexplained}）")
        return "；".join(bad) or None
    check("假設判定：輸出兩邊、依規則分類", t_hypo)

    def t_hypo_bad():
        text = _fx_summary(hypo=HYPO_OK) + "\n" + _fx_log(HYPO_BLOCK)
        try:
            parse_hypothetical(text)
        except InputError:
            return None
        return "同一份 log 有兩種假設判定 → 無法比對"
    check("假設判定：同一份 log 兩種不同的行 → 無法比對", t_hypo_bad)

    def t_others_both_sides():
        rep, _, _ = cls(_fx_side(), _fx_side(249, checks=_fx_checks(extra=[DEPENDABOT])))
        text = "\n".join(rep.lines)
        return None if text.count("不是 workflow 產生的") == 2 and "dependabot（Dependabot 設定驗證）" in text \
            else f"兩邊都要列出不是 workflow 產生的 check 與來源（得到 {text[:400]!r}）"
    check("check：兩邊都列出不是 workflow 產生的 check", t_others_both_sides)

    def t_same_name():
        dup = _fx_checks(extra=[("CodeQL", "github-advanced-security", "success")])
        _, e, u = cls(_fx_side(checks=dup), _fx_side(249))
        return None if u >= 1 else "同名同來源的 check 多一個 → 需要說明（不能合併成一項）"
    check("check：同名 check 的個數不同 → 需要說明", t_same_name)

    def t_nightly_fallback():   # 維護者決定（#240 留言）：當天沒有 nightly → 取之前最近一次，相同算預期內，輸出註明
        old = {**_fx_nightly(), "same_day": False, "date": "2026-10-31"}
        rep, e, u = cls(_fx_side(), _fx_side(249), old)
        if (e, u) != (0, 0) or "取之前最近的一次" not in "\n".join(rep.lines):
            return f"相同 → 沒有差異、輸出註明不是當天（得到 {e}、{u}）"
        _, e, u = cls(_fx_side(), _fx_side(249), {**old, "g1_log": _fx_nightly(91)["g1_log"]})
        return None if u >= 1 else "不是當天、筆數不同 → 需要說明"
    check("G1：當天沒有 nightly → 取之前最近一次並註明", t_nightly_fallback)

    def t_dependabot():
        _, e, u = cls(_fx_side(checks=_fx_checks(extra=[DEPENDABOT])), _fx_side(249))
        if (e, u) != (1, 0):
            return f"PR 多 Dependabot check 應預期內 1、需要說明 0（得到 {e}、{u}）"
        _, e, u = cls(_fx_side(), _fx_side(249, checks=_fx_checks(extra=[DEPENDABOT])))
        return None if (e, u) == (1, 0) else f"基準多 Dependabot check 也是預期內（得到 {e}、{u}）"
    check("分類：Dependabot 設定驗證 check → 預期內", t_dependabot)

    def t_base_changed():   # #368：pr-base-changed.yml 的「目標分支一致性」check
        bc = lambda name="目標分支一致性", state="success": (name, "github-actions", state)
        note = "目標分支一致性（內文變更，不需重跑）"
        for label, pr, base, want in [
            ("只在 PR、success", [bc()], [], (1, 0)),
            ("只在基準、success", [], [bc()], (1, 0)),
            ("兩邊個數不同（基準多一次內文變更）", [bc()], [bc(), bc(note)], (1, 0)),
            ("內文變更的變體只在 PR", [bc(), bc(note)], [bc()], (1, 0)),
        ]:
            _, e, u = cls(_fx_side(checks=_fx_checks(extra=pr)), _fx_side(249, checks=_fx_checks(extra=base)))
            if (e, u) != want:
                return f"{label} → 預期內 {want[0]}、需要說明 {want[1]}（得到 {e}、{u}）"
        _, e, u = cls(_fx_side(checks=_fx_checks(extra=[bc(state="failure")])), _fx_side(249))
        return None if e == 0 and u >= 1 else \
            f"PR 的「目標分支一致性」是 failure → 必須列為需要說明、不得算預期內（得到 {e}、{u}）"
    check("分類：目標分支一致性 check（#368）→ success 預期內、failure 照實列出", t_base_changed)

    def t_checks_unexplained():
        bad = []
        for label, pr in (("多一個 workflow check", _fx_checks(extra=[("新 job", "github-actions", "success")])),
                          ("少一個 check", _fx_checks(drop=("CodeQL",))),
                          ("結果不同", _fx_checks(change={"grype": "success"})),
                          ("別的 app 的 check", _fx_checks(extra=[("x", "some-app", "success")]))):
            _, e, u = cls(_fx_side(checks=pr), _fx_side(249))
            if u < 1:
                bad.append(label)
        _, e, u = cls(_fx_side(checks=_fx_checks(change={"grype": "failure"})),
                      _fx_side(249, checks=_fx_checks(change={"grype": "failure"})))
        if u < 1:
            bad.append("兩邊同樣失敗也要說明")
        return f"應需要說明：{bad}" if bad else None
    check("分類：其他 check 差異 → 需要說明", t_checks_unexplained)

    def t_g1_nightly():
        pr = _fx_side(summary=_fx_summary(g1_adv=92), g1=_fx_g1(known=92))
        base = _fx_side(237, summary=_fx_summary(g1_adv=7), g1=_fx_g1(known=7))
        _, e, u = cls(pr, base)
        if (e, u) != (1, 0):
            return f"G1 7→92、和 nightly 相同 → 預期內 1、需要說明 0（得到 {e}、{u}）"
        _, e, u = cls(pr, base, _fx_nightly(91))
        if u < 1:
            return "G1 和 nightly 不同 → 需要說明"
        _, e, u = cls(_fx_side(), _fx_side(249), _fx_nightly(91))
        if u < 1:
            return "PR 和基準相同、但和 nightly 不同 → 仍需要說明（以 nightly 為準）"
        _, e, u = cls(_fx_side(summary=_fx_summary(g1_adv=93), g1=_fx_g1(known=92)), base)
        return None if u >= 1 else "表格 advisory 的變化和已知漏洞的變化不一致 → 需要說明"
    check("分類：G1 筆數和當天 nightly 相同 → 預期內", t_g1_nightly)

    def t_allowlist():
        plain = _fx_summary(g1_note="")
        _, e, u = cls(_fx_side(), _fx_side(249, summary=plain, g1=_fx_g1(skipped=True)))
        if (e, u) != (1, 0):
            return f"PR 有掃描、多 allowlist 句 → 預期內 1、需要說明 0（得到 {e}、{u}）"
        _, e, u = cls(_fx_side(summary=plain, g1=_fx_g1(skipped=True)), _fx_side(249))
        if (e, u) != (1, 0):
            return f"基準有掃描、多 allowlist 句 → 預期內（得到 {e}、{u}）"
        _, e, u = cls(_fx_side(g1=_fx_g1(skipped=True)), _fx_side(249, summary=plain, g1=_fx_g1(skipped=True)))
        if u < 1:
            return "slopcheck 略過卻出現 allowlist 句 → 需要說明"
        _, e, u = cls(_fx_side(summary=_fx_summary(g1_note=ALLOW + "；另一句")), _fx_side(249))
        return None if u >= 1 else "allowlist 句以外的說明不同 → 需要說明"
    check("分類：有掃描的那邊多 allowlist 句 → 預期內", t_allowlist)

    def t_gate_unexplained():
        _, e, u = cls(_fx_side(summary=_fx_summary(g2="`fail` | 1 | 0 | x")), _fx_side(249))
        return None if u >= 1 else "G2 列不同 → 需要說明"
    check("分類：其他閘門列不同 → 需要說明", t_gate_unexplained)

    def t_validate_cls():
        bad = []
        _, e, u = cls(_fx_side(validate=_fx_validate(runs=((1, 0), (1, 1), (2, 0)))), _fx_side(249))
        if u < 1:
            bad.append("PR 有錯誤")
        _, e, u = cls(_fx_side(validate=_fx_validate(extra_warn="  WARN 新警告")), _fx_side(249))
        if u < 1:
            bad.append("警告內容不同")
        _, e, u = cls(_fx_side(validate=_fx_validate(runs=((2, 0), (1, 0), (2, 0)))), _fx_side(249))
        if u < 1:
            bad.append("警告數不同")
        return f"應需要說明：{bad}" if bad else None
    check("分類：validate 有錯誤或警告不同 → 需要說明", t_validate_cls)

    def t_kev():
        _, e, u = cls(_fx_side(g1=_fx_g1(kev=1)), _fx_side(249))
        return None if u >= 1 else "KEV 命中數不同 → 需要說明"
    check("分類：KEV 命中數不同 → 需要說明", t_kev)

    # ---- G3 工具剖析失敗（#456）：G3 列的差異只來自 nightly 裡的工具剖析失敗 → 預期內；多一則 → 需要說明
    def t_g3_notes():
        rule = "__w._temp.semgrep-rules.yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell"
        rows = [("Internal matching error", rule, ".github/workflows/pr-gates.yml")] * 2
        row = ("`incomplete` | 0 | 0 | semgrep：semgrep.sarif 回報工具執行未成功：{n} 則工具執行通知"
               "（Internal matching error {n}：.github/workflows/pr-gates.yml）；其中 {n} 則是工具剖析失敗"
               "；ASVS5-V1.2 未實測（負責工具未完成：semgrep） ")
        bad = []
        ok = compare(_fx_side(250, summary=_fx_summary(g3=row.format(n=2), notes=rows)), _fx_side(249), _fx_nightly(notes=rows))
        if [x for x in ok.unexplained if "G3" in x] or not [x for x in ok.expected if "G3" in x]:
            bad.append(f"全部在 nightly 裡應為預期內（得到 需要說明 {ok.unexplained}）")
        more = compare(_fx_side(250, summary=_fx_summary(g3=row.format(n=3), notes=rows + rows[:1])), _fx_side(249),
                       _fx_nightly(notes=rows))
        if not [x for x in more.unexplained if "不在 nightly 裡" in x]:
            bad.append(f"比 nightly 多一則應逐筆列為需要說明（得到 {more.unexplained}）")
        try:
            compare(_fx_side(250), _fx_side(249), dict(_fx_nightly(), semgrep_log=_fx_log("沒有清單")))
            bad.append("nightly 的清單讀不到應丟出 InputError")
        except InputError:
            pass
        return "；".join(bad) or None
    check("G3 工具剖析失敗和 nightly 比對（#456）", t_g3_notes)

    # ---- main：退出碼；gh 注入，不連網
    def fake_gh(pr_checks=None, base_checks=None, pr_g1=None, runs_status="completed", fail_path=None, pr_split=None):
        """pr_split：PR 那一邊的受信任樹版 validate 在獨立 job（#508）；值為 (PR job 的 log, 受信任 job 的 log)。"""
        heads = {"250": "a" * 40, "249": "b" * 40}
        side_checks = {"a" * 40: pr_checks or _fx_checks(), "b" * 40: base_checks or _fx_checks()}
        logs = {"1": _fx_summary(), "2": _fx_validate(), "3": pr_g1 or _fx_g1(), "4": _fx_summary(), "5": _fx_validate(),
                "6": _fx_g1(), "9": _fx_nightly()["g1_log"], "8": _fx_nightly()["semgrep_log"]}
        if pr_split:
            logs["2"], logs["7"] = pr_split

        def gh(args):
            if args == ["--version"]:
                return "gh version 2.104.0 (2026-11-12)\n"
            path = next(a for a in args if a.startswith(REPO))
            if fail_path and fail_path in path:
                raise InputError(f"gh api {path} 失敗")
            if m := re.search(r"/pulls/(\d+)$", path):
                return heads[m[1]] + "\n"
            if m := re.search(r"/commits/(\w+)/check-runs", path):
                return "\n".join(json.dumps({"name": c["name"], "app": c["source"],
                                             "status": "completed" if bucket(c["state"]) != "pending" else c["state"],
                                             "conclusion": c["state"] if bucket(c["state"]) != "pending" else None})
                                 for c in side_checks[m[1]])
            if "/status?" in path:
                return ""
            if m := re.search(r"head_sha=(\w)", path):
                k = "1" if m[1] == "a" else "2"
                return json.dumps({"id": int(k), "name": "VibeSec PR Gates", "path": PR_GATES, "event": "pull_request",
                                   "status": runs_status, "created_at": "2026-11-01T09:18:08Z"})
            if m := re.search(r"/runs/(\d+)/jobs", path):
                if m[1] == "9":   # nightly：G1 全量與 semgrep 全量兩個 job（#456）
                    return "\n".join(json.dumps(j) for j in ({"id": 9, "name": "G1 全量供應鏈 x", "status": "completed"},
                                                              {"id": 8, "name": "Semgrep 全量（無 baseline）", "status": "completed"}))
                ids = {"1": (1, 2, 3), "2": (4, 5, 6)}[m[1]]
                names = {1: JOB_SUMMARY, 2: "倉庫驗證（validate.py）", 3: "G1 供應鏈與 Slopsquatting"}
                jobs = [{"id": i, "name": names[(i - 1) % 3 + 1], "status": "completed"} for i in ids]
                if pr_split and m[1] == "1":
                    jobs.append({"id": 7, "name": "受信任驗證（default branch 的 validate.py 驗 PR head）", "status": "completed"})
                return "\n".join(json.dumps(j) for j in jobs)
            if NIGHTLY in path:
                return json.dumps({"id": 9, "created_at": "2026-11-01T18:01:10Z", "status": "completed"})
            if m := re.search(r"/jobs/(\d+)/logs", path):
                return logs[m[1]]
            raise AssertionError(f"未預期的 gh 呼叫：{args}")
        return gh

    def run(argv, gh):
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = main(argv, gh=gh)
        return rc, out.getvalue()

    def t_main():
        bad = []
        # #508 之後 PR job 的 log：PR 版與 enforce 副本兩次（警告內容與單一 job 時相同）
        own = _fx_log("通過 378 項；警告 1；錯誤 0", WARN_TRIFECTA, "##[group]Run x",
                      "通過 378 項；警告 2；錯誤 0", WARN_G4, WARN_TRIFECTA, "##[group]Run y")
        for label, gh, want in (
            ("相同", fake_gh(), 0),
            ("只有 Dependabot", fake_gh(pr_checks=_fx_checks(extra=[DEPENDABOT])), 0),
            ("KEV 不同", fake_gh(pr_g1=_fx_g1(kev=1)), 1),
            ("API 失敗", fake_gh(fail_path="/jobs/2/logs"), 2),
            ("找不到 nightly", fake_gh(fail_path=NIGHTLY), 2),
            # #508：PR 的受信任樹版在獨立 job、基準是舊的單一 job → 照樣組回三次比對
            ("受信任樹版在獨立 job", fake_gh(pr_split=(own, _fx_validate(runs=((1, 0),)))), 0),
            ("獨立 job 的錯誤數不同", fake_gh(pr_split=(own, _fx_validate(runs=((1, 1),)))), 1),
            ("獨立 job 的 log 拿不到", fake_gh(pr_split=(own, ""), fail_path="/jobs/7/logs"), 2),
        ):
            rc, out = run(["250", "--baseline", "249"], gh)
            if rc != want:
                bad.append(f"{label} 應 exit {want}（得到 {rc}：{out[-200:]!r}）")
        rc, out = run(["250", "--baseline", "249"], fake_gh(pr_checks=_fx_checks(change={"CodeQL": "in_progress"})))
        if rc != 2 or "CI 未完成" not in out or "| G1 |" in out:
            bad.append(f"CI 未完成 → exit 2、不比對（得到 {rc}：{out!r}）")
        rc, out = run(["250", "--baseline", "249"], fake_gh(runs_status="in_progress"))
        if rc != 2 or "CI 未完成" not in out:
            bad.append(f"run 未結束 → exit 2（得到 {rc}）")
        for argv in (["250"], ["250", "249"], ["x", "--baseline", "249"]):
            if run(argv, fake_gh())[0] != 4:
                bad.append(f"{argv} 應 exit 4")
        return "；".join(bad) or None
    check("main：退出碼 0／1／2／4，CI 未完成時不比對", t_main)

    def t_gh_version():   # #274：啟動時先驗 gh >= 2.97.0；過舊或無法判讀 → exit 2 並提示升級，不發 API 請求
        for raw, want in (("gh version 2.62.0 (2024-11-14)\n", "2.62.0"), ("gh version unknown\n", "2.97.0")):
            calls = []
            def old_gh(args, raw=raw, calls=calls):
                calls.append(args)
                return raw if args == ["--version"] else _fx_summary()
            rc, out = run(["250", "--baseline", "249"], old_gh)
            if rc != 2 or calls != [["--version"]] or want not in out or "2.97.0" not in out or "升級" not in out:
                return f"{raw.strip()!r} 應先查 --version 並 exit 2 提示升級（rc={rc}, calls={calls}, out={out!r}）"
        return None
    check("main：gh 版本低於 2.97.0 或無法判讀 → exit 2 並提示升級", t_gh_version)
    return fails


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        _fails = selftest()
        for f in _fails:
            print(f"FAIL {f}")
        print("compare_ci selftest ok" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        sys.exit(1 if _fails else 0)
    sys.exit(main(sys.argv[1:]))
