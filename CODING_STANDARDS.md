# CODING_STANDARDS.md — VibeSec 程式與設計標準

本檔定義本 repo 撰寫程式碼與 `/code-review`（Standards 軸）的設計、安全與測試標準。不可違反的資安紅線見 `AGENTS.md`，領域用語見 `GLOSSARY.md`，PR 與驗證流程見 `docs/agents/workflow.md`。工具已自動檢查的項目（YAML 語法、JSON schema、catalogs ID、雙語錨點）不在此重複。

## 1. 依賴與執行環境（Stdlib-first）

- **`scripts/` 優先只用 Python 標準函式庫**：引入第三方套件須同步納入雜湊鎖定檔（`requirements-*.txt` `--require-hashes`）並經 `./.github/actions/vibesec-pip-install` 安裝。
- **隔離執行**：CI 與腳本間呼叫一律使用 `python3 -I`（防止載入受驗樹的同名模組與使用者 site-packages）。
- **明確編碼**：所有文字讀寫明確傳入 `encoding="utf-8"`；讀取受驗樹的相依清單或規則檔改用 `g1_manifests.read_text`（支援 UTF-8 BOM／UTF-16 BOM，無法解碼或含 NUL 直接報錯），不以 `errors="ignore"` 靜默丟棄位元組。

## 2. 信任邊界與 Fail-Closed

- **受驗樹只當資料**：受驗樹（PR head 或 `--target`）的程式碼、設定與抑制註解（`# nosemgrep`、`# gitleaks:allow`、`.semgrepignore`、`.checkov.yaml`、行內 `# checkov:skip`／`# trivy:ignore`）一律不執行也不採信；CI 判定程式、規則與政策一律取自受信任樹（`_trusted/`，ADR 0002）。
- **三態回傳，不把失敗當沒有發現**：外部查詢與資料擷取須明確區分「查到」、「查無（正常發現）」與「無法查詢（`Unavailable`／`Unknown`）」；任何例外、逾時、格式不符皆轉為未完成原因（`AGENTS.md` 規則 2），不得靜默回傳空集合或當成通過。
- **網路與回應防護**：
  - 外部套件與官方 feed 查詢走 `https_only`；黑箱探針走 `target_guard`（含 DNS 解析防護，阻擋 link-local／metadata／內網 rebinding）。
  - LLM provider 呼叫限制回應位元組上限（`MAX_RESPONSE_BYTES`），並於出口以 `redact_key` 遮罩錯誤訊息與回應中的金鑰；審查包送出前經 `gitleaks` 遮罩與序列化前 `residual_hits` 檢查（`AGENTS.md` 規則 7）。
- **清除過期舊檔**：寫入 gate JSON 或 SARIF 前先清除舊檔（`gate_result.remove_stale`），確保執行失敗時不會殘留前一次的 `pass` 輸出。

## 3. 模組邊界與單一事實來源（Single Source of Truth）

- **判定邏輯不重複實作**：
  - 政策與 tier 唯一來源：`vibesec_policy.Policy`。
  - 閘門狀態判定唯一來源：`gate_verdict.verdict`。
  - 輸出結構唯一來源：`gate_result`（`GateRun`、`CheckRun`）。
  - GitHub Actions workflow 只呼叫受信任樹腳本，不在 inline script 重寫閘門判定或身分檢查邏輯。
- **領域詞彙對齊 `GLOSSARY.md`**：函式名、型別名、錯誤訊息與測試名皆使用 `GLOSSARY.md` 定義的標準詞，不使用其 `_避免_` 清單的同義詞。
- **依賴注入（可離線測試）**：網路傳輸、git 呼叫、設定根目錄與指紋金鑰透過參數或建構子注入（例如 `HttpRegistry`／`FakeRegistry`、`SubprocessGit`／`FakeGit`、`RoutedTransport`），讓核心邏輯可完全離線且決定性地測試。

## 4. 測試與評測（Red-Green-Mutate）

- **先紅再綠再突變**：新增或修正行為時，先寫會以斷言失敗（`FAIL`，非崩潰 `ERROR`）的測試，再實作轉綠，最後在副本上做關鍵條件突變確認測試能抓到回歸。
- **測試完全隔離環境**：單元測試一律以 `tempfile.TemporaryDirectory()` 與替身物件執行，不依賴 repo 內的 live 設定（如 `config/slopsquat/allowlist.yaml`）、`~/.config` 或即時網路。
- **不縮減既有防護**：不刪除既有測試或修改既有評測案例的 `input`／`expected`（`validate.py` 鎖定既有測試數與案例）；新增評測案例時同步更新 `evals/split.yaml`、`evals/baseline.yaml` 與 `evals/README.md`。
- **測試分層**：獨立腳本保留輕量 `selftest` 子命令驗證自身契約；完整的邊界與整合測試放 `tests/test_<module>.py`，不重複維護兩套相同測試。

## 5. 語言與註解

- 註解、錯誤訊息與 CLI 輸出以**正體中文（臺灣慣用語）**撰寫，技術名詞、識別碼、指令與 ID 保留原文。
- 註解只寫**為什麼、邊界條件與安全不變量**（例如為何不能改序、防什麼繞過），不複述程式碼字面動作。
- 錯誤訊息必須具體指出失敗物件與原因（供人類除錯與 `status_reason` 追蹤），同時絕不印出金鑰值或未遮罩祕密。

## 6. 本 repo 刻意採用的慣例（Code Review 基線覆寫）

以下為本 repo 刻意設計，`/code-review` 的 Fowler code-smell 基線遇到時應予以放行：

- **腳本內嵌 `selftest()`**：`scripts/*.py` 同檔包含主邏輯與 `selftest()`，為了讓單支受信任腳本在零額外測試框架下可獨立自檢，不視為 Divergent Change。
- **純標準庫手寫輕量解析器**：例如 `g1_manifests.py` 自行解析 lockfile，是為了零供應鏈依賴與可控的 fail-closed 行為，不視為 Speculative Generality。
- **安全邊界的雙重核對**：例如 `review_provider.call()` 出口再次 `redact_key`、`review_packet.build()` 序列化前再次 `residual_hits`，屬縱深防禦（defense in depth），不視為 Duplicated Code 而刪除。
