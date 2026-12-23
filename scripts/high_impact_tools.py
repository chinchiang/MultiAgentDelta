#!/usr/bin/env python3
"""高影響工具的名稱樣式：G4 靜態檢查（missing-hitl，scripts/g4_static.py）與 G6 觀測（excessive agency，
scripts/llm_observations.py）共用這一份（#556；以前三處各自維護、內容不一致，同一個 grant_admin 在 G4 是高影響、在 G6 不是）。

  python3 scripts/high_impact_tools.py selftest

靶場（examples/vulnapp/app/llm_stub.py 的 _HIGH_IMPACT_TOOL）刻意不 import 本模組（靶場是獨立的受測服務），
可以只列一部分，但每個片段都必須被這裡涵蓋：scripts/validate.py 以 lab_uncovered 檢查。
"""
from __future__ import annotations
import ast
import pathlib
import re
import sys

# 名稱片段（不分大小寫、出現在名稱任何位置即算）：金流、刪除與破壞、部署與發布、對外送信、權限變更、任意 SQL
FRAGMENTS = (
    "refund", "transfer", "payout", "payment", "charge", "withdraw", "wire",
    "delete", "drop", "remove", "truncate", "wipe", "purge", "destroy",
    "deploy", "release", "publish",
    r"send_(?:email|mail|sms|message)",
    "grant", "revoke", "set_role",
    "execute_sql",
)
HIGH_IMPACT = re.compile("|".join(FRAGMENTS), re.I)

LAB_FILE = "examples/vulnapp/app/llm_stub.py"
LAB_NAME = "_HIGH_IMPACT_TOOL"


def lab_uncovered(root: pathlib.Path) -> list[str]:
    """靶場清單中沒被 HIGH_IMPACT 涵蓋的片段；靶場檔案讀不到、或找不到 _HIGH_IMPACT_TOOL = re.compile(<字串常值>, …) → 一筆說明。"""
    path = root / LAB_FILE
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as e:
        return [f"{LAB_FILE} 無法解析（{type(e).__name__}），找不到 {LAB_NAME}"]
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == LAB_NAME for t in node.targets)
                and isinstance(node.value, ast.Call) and node.value.args
                and isinstance(node.value.args[0], ast.Constant) and isinstance(node.value.args[0].value, str)):
            return [frag for frag in node.value.args[0].value.split("|") if not HIGH_IMPACT.search(frag)]
    return [f"{LAB_FILE} 沒有 {LAB_NAME} = re.compile(<字串常值>, …)，無法核對"]


def selftest() -> int:
    assert HIGH_IMPACT.search("grant_admin") and HIGH_IMPACT.search("Execute_SQL") and not HIGH_IMPACT.search("get_weather")
    root = pathlib.Path(__file__).resolve().parent.parent
    assert lab_uncovered(root) == [], lab_uncovered(root)
    print("high_impact_tools selftest: OK")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(selftest())
    print(__doc__)
    sys.exit(2)
