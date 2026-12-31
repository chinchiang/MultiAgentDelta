#!/usr/bin/env python3
"""OWASP LLM Top 10 2025 目錄（config/catalogs/llm-top10-2025.yaml）結構與責任歸屬檢查（#358）。

檢查規則：
  1. 每項至少必須有 g6_checks 或 other_gates 之一（不可兩者皆空、無人負責）。
  2. g6_checks 內的每個名稱必須存在於 vibesec.yaml 的 gates.g6_ai_red_team.checks。
  3. other_gates 內的每個閘門 ID 必須是合法閘門（G0–G5）。
  4. 當 g6_checks 為空時，必須填寫非空字串 g6_not_covered_reason 說明不由 G6 檢查的原因；
     若 g6_checks 非空則不得同時填寫 g6_not_covered_reason。
"""
from __future__ import annotations
import sys

VALID_OTHER_GATES = frozenset({"G0", "G1", "G2", "G3", "G4", "G5"})


def catalog_problems(llm_data: dict | None, valid_g6_checks: set[str] | frozenset[str]) -> list[str]:
    errs: list[str] = []
    if not isinstance(llm_data, dict):
        return ["llm-top10-2025.yaml 頂層必須為物件"]
    items = llm_data.get("items")
    if not isinstance(items, list) or not items:
        return ["llm-top10-2025.yaml 缺 items 清單或為空"]
    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict):
            errs.append(f"llm-top10-2025.yaml items[{idx}] 必須為物件")
            continue
        cid = str(item.get("id") or f"items[{idx}]")
        g6 = item.get("g6_checks")
        other = item.get("other_gates")
        if not isinstance(g6, list):
            errs.append(f"llm-top10-2025.yaml {cid}: g6_checks 必須為清單")
            g6 = []
        if not isinstance(other, list):
            errs.append(f"llm-top10-2025.yaml {cid}: other_gates 必須為清單")
            other = []
        if not g6 and not other:
            errs.append(f"llm-top10-2025.yaml {cid}: g6_checks 與 other_gates 不可同時為空，必須標明負責閘門（#358）")
        for chk in g6:
            if chk not in valid_g6_checks:
                errs.append(f"llm-top10-2025.yaml {cid}: g6_checks 含未知檢查 {chk!r}（須列於 vibesec.yaml gates.g6_ai_red_team.checks）")
        for g in other:
            if g not in VALID_OTHER_GATES:
                errs.append(f"llm-top10-2025.yaml {cid}: other_gates 含不合法閘門 {g!r}（僅接受 G0–G5）")
        reason = item.get("g6_not_covered_reason")
        if not g6:
            if not isinstance(reason, str) or not reason.strip():
                errs.append(f"llm-top10-2025.yaml {cid}: g6_checks 為空時必須填寫非空 g6_not_covered_reason（#358）")
        elif reason is not None:
            errs.append(f"llm-top10-2025.yaml {cid}: g6_checks 非空時不得填寫 g6_not_covered_reason")
    return errs


def selftest() -> list[str]:
    valid = {"direct_prompt_injection", "denial_of_wallet"}
    fails: list[str] = []
    if catalog_problems({"items": [{"id": "LLM01:2025", "g6_checks": ["direct_prompt_injection"], "other_gates": ["G4"]},
                                   {"id": "LLM03:2025", "g6_checks": [], "g6_not_covered_reason": "由 G1 負責", "other_gates": ["G1"]}]}, valid):
        fails.append("合法項目不應報錯")
    if not catalog_problems({"items": [{"id": "LLM03:2025", "g6_checks": [], "other_gates": []}]}, valid):
        fails.append("g6_checks 與 other_gates 皆空應報錯")
    if not catalog_problems({"items": [{"id": "LLM03:2025", "g6_checks": [], "other_gates": ["G1"]}]}, valid):
        fails.append("g6_checks 為空缺 g6_not_covered_reason 應報錯")
    if not catalog_problems({"items": [{"id": "LLM01:2025", "g6_checks": ["unknown_check"], "other_gates": []}]}, valid):
        fails.append("未知 g6_checks 應報錯")
    if not catalog_problems({"items": [{"id": "LLM01:2025", "g6_checks": ["direct_prompt_injection"], "g6_not_covered_reason": "多餘", "other_gates": []}]}, valid):
        fails.append("g6_checks 非空卻帶 g6_not_covered_reason 應報錯")
    return fails


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        fs = selftest()
        for f in fs: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fs else f"失敗 {len(fs)} 項"))
        sys.exit(1 if fs else 0)
    sys.exit(0)
