# rulings/ — 人工裁決紀錄

每個 `requires_human: true` 的發現，經人工裁決後存成 `rulings/<finding_id>.yaml`（格式：`schemas/human-ruling.schema.json`，範例：`docs/templates/human-ruling.example.yaml`）。

- 這裡只放**人**寫的裁決。harness、模型與 bot 不得新增或修改此目錄的檔案。
- 每份裁決經 PR 合併，由另一位人員審查；PR 紀錄就是稽核軌跡。
- 裁決必填 `rule_id` 與 `commit`（受審 commit 的完整 40 碼）：裁決只適用於那個 commit、同一條規則的發現（#572）。同一個 commit、同一條規則、同一個 ID 的兩筆不同發現目前分不出來：發現還沒有穩定的內容指紋（#540），所以審查紀錄與裁決都要經 PR 與 CODEOWNERS 審核。
- `defer` 過了 `next_review_by` 就失效，發現回到待人工裁決：到期前要重新裁決（confirm／refute，或附新複查日的 defer）。`decided_at` 不得在未來；`human_note` 不單獨構成 confirm／refute 的硬證據（#586）。
- 提交前先跑：`python3 scripts/ruling.py check rulings/<finding_id>.yaml --findings reports/findings.json`
- 流程與規則見 `docs/09-multi-model-review.md` §12。
