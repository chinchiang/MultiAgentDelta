[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# ADR 0006：`vibesec.yaml` 的每個鍵都必須有讀取者或是鎖定值

- 狀態：已採納（2026-12-20）
- 相關：#331（盤點與 grilling 決定）、#385（登記表與檢查）、#386（清理）、#387、#388、`schemas/vibesec.schema.json`、`scripts/vibesec_config.py`、`scripts/validate.py`

## 背景

`vibesec.yaml` 被當成單一真實來源，但盤點時大約一半的鍵沒有任何程式讀取，改了不會有效果。其中有些鍵陳述的是 AGENTS.md 的規則，例如 `scoring.combine_scores: false`（規則 4）、`review.majority_vote: false`（規則 6）。把它們改成 `true`，設定檔看起來違反規則，實際行為卻沒變，也沒有任何檢查會報錯。反過來，把某個鍵調嚴同樣不會生效。

## 決定

1. **每個鍵都登記在 `schemas/vibesec.schema.json`，並恰好帶一種分類**：生效（`x-vibesec-readers`，列出讀取者）、鎖定值（`x-vibesec-pinned` 加 `x-vibesec-rule`）、待處理（`x-vibesec-pending`，過渡期）。未登記的鍵報錯。讀取者的檢查是弱檢查：檔案要存在、內容含有鍵的葉名字面，不證明程式真的讀了它。
2. **規則類的鍵鎖定，不刪除也不接上程式。** 刪掉會失去「規範在這裡寫明」的對照；接上程式則等於提供一個關掉規則的開關。鎖定值必須存在、值必須相等，否則 `validate.py` 報錯並引用規則。CI 的受信任 validate 另以 default branch 的 schema 檢查鎖定值，PR 不能先改 schema 再改值。
3. **路徑類的鍵刪除，不改成可設定。** 政策檔、目錄、名單的位置一律固定（docs/08 的固定路徑表）。可設定的路徑等於讓人把受信任的政策或名單指到別處。
4. **`enabled` 不接上閘門腳本。** CI 一律執行每道閘門；`enabled: false` 只讓 G0 回報覆蓋缺口、harness 不選這個閘門。接上閘門就是新增一個繞過的管道（AGENTS.md 規則 1）。
5. **待處理清單只減不增。** 上限寫在 `scripts/vibesec_config.py` 的 `PENDING_BASELINE`；CI 的受信任 validate 用 default branch 的這份清單，PR 不能自己加。待處理的鍵不得列在 `required`，之後刪除它的 PR 才不會被受信任的 schema 擋下。

## 後果

- 新增一個鍵就要同時登記讀取者，或說明它是哪一條規範的鎖定值。
- 讀取者是文字比對：鍵名剛好出現在註解裡也會通過。這個限制寫在 schema 的 `description`，靠 review 補。
- 外部專案沒有 `vibesec.yaml`：這份登記表只約束本 repo 的設定。

---

<a id="english"></a>

# ADR 0006: Every key in `vibesec.yaml` must have a reader or be a pinned setting

- Status: accepted (2026-12-20)
- Related: #331 (inventory and grilling decisions), #385 (registry and checks), #386 (cleanup), #387, #388, `schemas/vibesec.schema.json`, `scripts/vibesec_config.py`, `scripts/validate.py`

## Context

`vibesec.yaml` is treated as the single source of truth, yet the inventory found that about half of its keys had no reader, so changing them had no effect. Some of those keys state AGENTS.md rules, such as `scoring.combine_scores: false` (rule 4) and `review.majority_vote: false` (rule 6). Setting them to `true` made the file look like it broke the rules while behavior stayed the same, and no check reported it. In the other direction, tightening a key had no effect either.

## Decision

1. **Every key is registered in `schemas/vibesec.schema.json` with exactly one classification**: live (`x-vibesec-readers`, listing its readers), pinned (`x-vibesec-pinned` plus `x-vibesec-rule`), or pending (`x-vibesec-pending`, for the transition). An unregistered key is an error. The reader check is weak: the file must exist and contain the key's leaf name literally, which does not prove the code really reads it.
2. **Rule keys are pinned, neither deleted nor wired into code.** Deleting them loses the place where the rule is stated; wiring them in would add a switch that turns the rule off. A pinned key must be present with the same value, or `validate.py` reports an error that cites the rule. The trusted validate in CI also checks pinned values against the default branch's schema, so a PR cannot change the schema first and then the value.
3. **Path keys are deleted, not made configurable.** The locations of policy files, catalogs, and lists are fixed (the fixed-paths table in docs/08). A configurable path would let someone point the trusted policy or lists somewhere else.
4. **`enabled` is not wired into the gate scripts.** CI always runs every gate; `enabled: false` only makes G0 report a coverage gap and keeps the harness from choosing the gate. Wiring it in would add a bypass (AGENTS.md rule 1).
5. **The pending list only shrinks.** Its upper bound is `PENDING_BASELINE` in `scripts/vibesec_config.py`; the trusted validate in CI uses the default branch's copy, so a PR cannot add to it. Pending keys must not be `required`, so that a later PR deleting one is not rejected by the trusted schema.

## Consequences

- Adding a key means registering its reader at the same time, or stating which rule it pins.
- Readers are matched as text: a key name that only appears in a comment also passes. The schema's `description` states this limit, and review covers the gap.
- External projects have no `vibesec.yaml`: this registry only constrains this repo's settings.
