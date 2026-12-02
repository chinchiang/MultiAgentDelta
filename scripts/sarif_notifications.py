#!/usr/bin/env python3
"""VibeSec：從 SARIF 取出讓工具「沒有跑完」的執行通知（toolExecutionNotifications，#456）。只用標準函式庫。

  python3 -I scripts/sarif_notifications.py list --tool semgrep=reports/semgrep-full.sarif

哪些算（fail-closed，AGENTS.md 規則 2）：warning 以上的通知一律算，不分種類；SARIF 沒寫 level 時預設是 warning。
note 以下不算。格式錯誤的通知也算，記成「其他通知」。semgrep 的通知種類有：工具剖析失敗（Internal matching error、
Syntax error、Other syntax error）與規則逾時（Timeout）；以後出現新的種類也照算。
清單格式（sarif_gate 的 log 與 nightly 都用，compare_ci 讀取）：每個工具一行表頭，之後每則一行，tab 分隔：
  工具通知清單<TAB><工具><TAB><則數，或「無法讀取（原因）」>
  工具通知<TAB><工具><TAB><level><TAB><種類><TAB><規則><TAB><檔案>
規則照訊息原樣記錄（含 runner 的暫存路徑前綴）；檔案只取路徑、不取行號。取不到的欄位留空。
退出碼：0 全部讀得到；2 任一 SARIF 讀不到（無法判定）。
sarif_gate.py 以同一份函式判定 G2／G3；nightly 的 semgrep 容器沒有 PyYAML，所以本模組不依賴它。
"""
from __future__ import annotations
import argparse
import dataclasses
import json
import pathlib
import re
import sys

# semgrep 的通知文字開頭有兩種寫法：
#   「<種類> when running <規則> on <檔案>:」（Internal matching error、Timeout）
#   「<種類> at line <檔案>:<行>:」，規則另寫在「in rule '<規則>'」（Syntax error、Other syntax error）
# 檔案只取路徑、不取行號：行號會隨檔案內容位移，和 nightly 比對時不能靠它
_RUNNING = re.compile(r"^(?P<kind>.+?) when running (?P<rule>\S+) on (?P<file>[^\n]+?):?\s*(?:\n|$)")
_AT_LINE = re.compile(r"^(?P<kind>.+?) at line (?P<file>[^\n]+?):\d+:")
_IN_RULE = re.compile(r"in rule '(?P<rule>[^']+)'")
# 算「工具沒有跑完」的等級（fail-closed，AGENTS.md 規則 2）：不以通知種類列舉，新的通知格式也預設算
COUNTED_LEVELS = frozenset({"warning", "error"})
OTHER_KIND = "其他通知"   # 文字不是已知格式、也沒有 descriptor 的通知
# 工具剖析失敗（GLOSSARY）的種類：只用在原因的措辭上，哪些通知要算仍然只看等級
PARSE_FAILURE_KINDS = frozenset({"Internal matching error", "Syntax error", "Other syntax error"})


@dataclasses.dataclass(frozen=True)
class Notification:
    level: str
    kind: str
    rule: str
    file: str
    text: str = dataclasses.field(default="", compare=False)   # 原始訊息：只給原因文字用，不參與比較


def _classify(n: object) -> Notification | None:
    """一則通知 → Notification；等級不算未完成 → None。格式錯誤（不是物件、缺 message、等級不是字串）照樣算，
    記成「其他通知」：拿不到內容不等於沒事（AGENTS.md 規則 2）。"""
    if not isinstance(n, dict):
        return Notification("warning", OTHER_KIND, "", "")
    level = n.get("level", "warning")   # SARIF 2.1.0 §3.58.6：notification 的 level 預設是 warning
    if not isinstance(level, str):
        level = "warning"
    if level not in COUNTED_LEVELS:
        return None
    msg = n.get("message")
    text = msg.get("text") if isinstance(msg, dict) else None
    if not isinstance(text, str):
        return Notification(level, OTHER_KIND, "", "")
    if m := _RUNNING.match(text):
        return Notification(level, m["kind"], m["rule"], m["file"], text)
    if at := _AT_LINE.match(text):
        rule = _IN_RULE.search(text)
        return Notification(level, at["kind"], rule["rule"] if rule else "", at["file"], text)
    descriptor = n.get("descriptor")
    kind = descriptor.get("id") if isinstance(descriptor, dict) else None
    return Notification(level, kind if isinstance(kind, str) and kind else OTHER_KIND, "", _location_uri(n), text)


def _location_uri(n: dict) -> str:
    """訊息裡沒有檔案時，取通知的 locations（SARIF 2.1.0 §3.58.4）第一個 artifactLocation.uri；沒有 → 空字串。"""
    for loc in n.get("locations") or []:
        uri = (((loc.get("physicalLocation") if isinstance(loc, dict) else None) or {}).get("artifactLocation") or {}).get("uri")
        if isinstance(uri, str) and uri:
            return uri
    return ""


def incomplete_notifications(sarif: dict) -> list[Notification]:
    """SARIF 文件 → 代表工具沒有跑完的通知（warning 以上，依出現順序）。sarif 要先經 load() 驗證過結構
    （runs 是非空的物件陣列）；不是物件的 invocation 略過。"""
    out: list[Notification] = []
    for run in sarif["runs"]:
        for inv in run.get("invocations") or []:
            if not isinstance(inv, dict):
                continue
            for n in inv.get("toolExecutionNotifications") or []:
                if (c := _classify(n)) is not None:
                    out.append(c)
    return out


def summarize(notes: list[Notification], *, excerpt: int = 80) -> str:
    """通知 → 依「種類 × 檔案」彙整的一句話，例如「4 則工具執行通知（Internal matching error 3：a.yml、b.yml；Syntax error 1：c.yml）」。
    取不到檔案的通知附上截斷的訊息，看得出是什麼。"""
    by_kind: dict[str, list[Notification]] = {}
    for n in notes:
        by_kind.setdefault(n.kind, []).append(n)
    parts = []
    for kind, group in by_kind.items():
        files = list(dict.fromkeys(n.file for n in group if n.file))
        texts = list(dict.fromkeys(" ".join(n.text.split())[:excerpt] for n in group if not n.file and n.text))
        detail = "、".join(files + texts)
        parts.append(f"{kind} {len(group)}" + (f"：{detail}" if detail else ""))
    parse = sum(n.kind in PARSE_FAILURE_KINDS for n in notes)
    return (f"{len(notes)} 則工具執行通知（" + "；".join(parts) + "）"
            + (f"；其中 {parse} 則是工具剖析失敗" if parse else ""))


LIST_HEADER, LIST_ITEM = "工具通知清單", "工具通知"   # 清單的表頭與每則的第一欄


def load(path: pathlib.Path) -> tuple[dict | None, str | None]:
    """SARIF 檔 → (文件, None)；讀不到 → (None, 原因)。sarif_gate 與清單共用同一份判斷，閘門與清單不會一邊算「讀得到」、
    另一邊算「讀不到」。原因的文字 sarif_gate 會沿用：「不存在」代表工具狀態是 missing。"""
    path = pathlib.Path(path)
    if not path.is_file():
        return None, f"{path.name} 不存在（工具未執行、失敗或 artifact 缺席）"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        return None, f"{path.name} 無法解析（{type(e).__name__}）"
    runs = doc.get("runs") if isinstance(doc, dict) else None
    if not isinstance(runs, list) or not all(isinstance(r, dict) for r in runs):
        return None, f"{path.name} 沒有 runs 或 runs 內容不是物件（不是有效的 SARIF）"
    if not runs:
        # 空的 runs 代表工具沒有產出任何分析（與「有跑、沒發現」不同）；不能當成 pass（incomplete ≠ pass）
        return None, f"{path.name} 的 runs 為空（工具沒有產出分析結果）"
    return doc, None


def list_lines(tool: str, path: pathlib.Path) -> tuple[list[str], bool]:
    """一個工具的清單（表頭＋每則一行，tab 分隔）與是否讀得到。讀不到時只有表頭，數量欄寫「無法讀取（原因）」，
    讀的一方（compare_ci）因此分得出「0 則」和「沒有清單」。欄位裡的 tab 與換行換成空白，一則永遠只佔一行。"""
    doc, problem = load(path)
    if doc is None:
        return [f"{LIST_HEADER}\t{tool}\t無法讀取（{problem}）"], False
    notes = incomplete_notifications(doc)
    clean = lambda v: " ".join(str(v).split())
    return ([f"{LIST_HEADER}\t{tool}\t{len(notes)}"]
            + [f"{LIST_ITEM}\t{tool}\t" + "\t".join(clean(v) for v in (n.level, n.kind, n.rule, n.file)) for n in notes]), True


def main(argv: list[str] | None = None) -> int:
    """list --tool <name>=<sarif> …：印出各工具的清單。全部讀得到 → 0；任一讀不到 → 2（無法判定）。"""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("list", allow_abbrev=False)
    lp.add_argument("--tool", action="append", required=True, help="<name>=<sarif path>")
    a = ap.parse_args(argv)
    ok = True
    for spec in a.tool:
        name, _, path = spec.partition("=")
        lines, readable = list_lines(name, pathlib.Path(path))
        print("\n".join(lines))
        ok = ok and readable
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
