# reviews/ — G4 LLM 審查紀錄

`/vibesec-harness` 執行 G4 LLM 審查後寫出 `reports/g4-review.yaml`（`reports/` 不入版控）。人確認內容後複製為 `reviews/g4/<commit>.yaml` 提交（格式：`schemas/g4-review.schema.json`，範例：`docs/templates/g4-review.example.yaml`，`<commit>` = 紀錄的 `commit`，40 碼）。

- harness、模型與 bot 不得寫入此目錄；`recorded_by.handle` 填複製提交的人（harness 產出時留空；空白的紀錄不會被採信）。
- **不能自證**：紀錄由某個 PR 新增或修改時，需要非 PR 作者在該 PR 目前的 head 上 approve，且 `recorded_by` 不是 PR 作者，G4 才可能是 `pass`；否則最高 `pending`。PR 內 commit 的作者與提交者也算參與者（#603）：他們的 approve 不算數，也不能當 `recorded_by`／`decided_by`；有 commit 的作者或提交者認不出 GitHub 帳號（email 沒有連結帳號）時無法確認，一律不採信。
- CI 的 G4 job（`scripts/g4_review.py gate`）只採用對 PR head **有效**的紀錄：紀錄的 `commit` 是 head 的祖先，且其後只動過 `reviews/g4/`、`rulings/`。再改程式碼就要重跑審查。`scope: diff` 的紀錄另須涵蓋整個 PR（#571）：`diff_base` 與 `commit` 的內容要有差異（空的 diff 不算審過），而且 `diff_base` 要落在目標分支上、不早於 PR 與目標分支的 merge-base（merge-base ≤ `diff_base` ≤ 目標分支）。比 merge-base 早也不採用：變更若把目標分支之後修掉的內容改回去，`diff_base..commit` 的 diff 看不到；只審其中幾個 commit 的紀錄不採用。
- 紀錄只陳述審查發生了什麼：意見全部保留、不多數決、分歧 → `requires_human: true`（結論只來自 `rulings/` 的人工裁決）。違規的紀錄讓 `validate.py` 失敗。
- 提交前先跑：`python3 scripts/g4_review.py check reviews/g4/<commit>.yaml`
- 紀錄與裁決都要是一般檔：`reviews/g4/`、`rulings/` 底下（含路徑上的目錄）是 symlink 的一律不採用（#601）。連結的目標可以放在 CODEOWNERS 沒涵蓋的路徑，改目標就等於改紀錄。
- 本機（`/vibesec-harness`、`scripts/g4_access.py`）的「可信」比 CI 嚴（#503）：紀錄與它引用的每個裁決（`ruling_ref`）都要已提交、沒有未提交的修改，而且在受信任分支（`refs/remotes/origin/HEAD` 指向的分支，沒有設定時 `origin/main`）上有內容相同的檔案；只在本機 HEAD 的紀錄或裁決沒有經過 PR 與 CODEOWNERS 審核，G4 最高 `pending`。取不到受信任分支（沒有 `git fetch origin`）時同樣 fail-closed。未被紀錄引用的 `rulings/` 修改不影響紀錄。這是本機的盡力檢查：能改本機 ref 的人仍能繞過，以 CI 的結果為準。
- 狀態推導規則見 `docs/05-g4-access-control-agent-review.md`「阻擋政策」。

## 外部專案：`reviews/g4/external/<commit>.yaml`

`--target` 掃其他專案時（`scripts/g4_access.py --target <dir>`），G4 LLM 審查紀錄放在**本 repo** 的 `reviews/g4/external/<commit>.yaml`（2026-10-06 人工決定）；被測專案自己的 `reviews/g4/`、`rulings/` 一律不採信（不得自證）。

- 格式、規則、提交方式與上面相同：`<commit>` = 被測專案審查時的 HEAD（40 碼），`recorded_by.handle` 填複製提交的人，經 PR 由 CODEOWNERS 審核；同樣不能自證（`recorded_by` 不是 PR 作者，且須在 PR head 上 approve）。CI 的「外部 G4 紀錄不得自證」check（`.github/workflows/review-record-trust.yml`）會自動檢查這條規則：本 PR 新增或修改的外部紀錄，`recorded_by` 必須是在目前 head 上 approve、且不是 PR 作者的協作者。有人 approve、request changes 或 dismiss 時會重新判定；approve 之後再 push 就要重新 approve。這個 check 要在 branch protection 設為 required 才會擋 merge。建議在 `recorded_by.note` 寫明被測專案（例如 `chinchiang/MultiAgentBeta`）。
- 外部發現的人工裁決同樣放本 repo 的 `rulings/`。不論有沒有被紀錄引用，本 PR 新增或修改的每一份裁決都由同一個 check 以 `ruling.py trust` 核對：`decided_by` 必須是在目前 head 上 approve 的有效核准者（#362，docs/09 §12）。本 PR 新增或修改的裁決，只要被任何外部紀錄引用（紀錄本身沒改也算），`decided_by` 同樣必須是在目前 head 上 approve 的非 PR 作者（#600）。本機以 `--target` 採用外部紀錄時，紀錄引用的裁決也必須已提交、且與受信任分支的版本相同，否則 G4 最高 `pending`。
- 紀錄只在以下條件下採用，否則 `VS-G4-LLM-REVIEW` 維持 `pending`：
  - `<commit>` 恰好是被測專案目前的 HEAD：紀錄不會提交到被測專案，所以它的任何新 commit 都是新的程式碼，要重新審查。
  - 被測專案追蹤中的檔案沒有未提交的修改：掃描的就是紀錄審查的內容。
  - 紀錄通過 `scripts/g4_review.py check`。
- 紀錄尚未提交到本 repo、只在本機 HEAD 而不在受信任分支（未經 PR 與 CODEOWNERS），或 `recorded_by.handle` 空白 → G4 最高 `pending`（#503）。
- `validate.py` 會檢查這裡每一份紀錄的規則與檔名。
