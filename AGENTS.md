# AGENTS.md — VibeSec repo 規範（給 harness agent 與所有 AI 協作者）

本 repo 是「Vibe Coding G0 前置與 G1–G6 六道資安閘門」框架的文件、設定與靶場。主設定在 `vibesec.yaml`；執行或修改閘門流程前，先讀 `docs/08-harness-agent.md`。規範只改本檔，並於同 PR 同步英文譯本 `docs/agents/rules.en.md`。

## 不可違反的規則

規則編號被程式碼與文件引用（「AGENTS.md 規則 N」「#N」「第 N 條」）：新增規則一律接在最後，既有編號保持不變。

1. **閘門不可繞過**：不得停用、跳過、放寬任何 `vibesec.yaml` 中 `enabled: true` 的閘門，也不得修改 `config/policy/blocking-policy.yaml` 把 blocking 降為 advisory 來讓檢查通過。要改政策必須由人類在獨立 PR 中決定。
2. **incomplete ≠ pass**：工具缺席、逾時、API 失敗、缺帳號、缺文件、環境無法啟動 → 該閘門狀態為 `incomplete` 並寫明 `status_reason`。絕不產生「通過」。清單沒列到的情況一樣 fail-closed：拿不到證據，就是 `incomplete`。
3. **ID 只能查目錄**：CWE、CVE、ASVS 控制編號、OWASP LLM Top 10 編號必須來自 `config/catalogs/`，不得猜測。查不到就填 `null` 並在 `notes` 說明。
4. **評分不混算**：CVSS v4.0 向量與分數、EPSS 與查詢日、KEV 與日期分欄記錄，不做任何 `CVSS × EPSS × 模型信心` 的自訂乘法。模型自評信心不轉成證據等級。
5. **證據等級與驗證狀態分開**：`evidence_grade`（E0–E3）描述證據有多可信；`validation_status`（pending/confirmed/refuted）描述目前結論；兩者都不等於嚴重度。
6. **多模型審查規則**：高風險控制至少兩個不同 `family` 的模型獨立檢查；第一輪不交換結論；之後最多兩輪交叉質疑；保留少數意見；不多數決；分歧交人工裁決（`requires_human: true`）。
7. **不得外傳**：未分類資料留在地端 provider；只有 `config/providers.yaml` 標記 `allowed_data_classes` 包含該資料分級的 provider 才可接收該內容。報告中的祕密只保留遮罩與指紋。
8. **靶場只能打靶場**：`examples/vulnapp` 是刻意有漏洞的測試目標。G5/G6 的攻擊性探針只能對 `VIBESEC_TARGET_URL` 指向的、已授權的測試環境執行。

## 命名與格式慣例

- 閘門 ID：`G0`–`G6`；規則 ID：`vibesec.g<N>.<kebab-name>`；Finding ID：`VS-YYYYMMDD-<8 hex>`。
- 控制 ID：`ASVS5-V<章>.<節>`（自編到節，見 `config/catalogs/asvs-5.0-controls.yaml`）、`LLM01:2025`…`LLM10:2025`、`MAESTRO-L1`…`MAESTRO-L7`、`VS-G<N>-<NAME>`。
- 所有輸出必須符合 `schemas/finding.schema.json`、`schemas/gate-result.schema.json`；SARIF 2.1.0 給程式位置類發現，架構類發現進 `risk_register.json`。

### 文件語言

- 文件以正體中文（臺灣慣用語）撰寫，技術名詞、識別碼、指令與 ID 保留原文；程式碼註解與工具輸出維持正體中文。
- **雙語集合**（`GLOSSARY.md`、`docs/agents/`、`docs/adr/`、`docs/research/`，含目錄內新增檔案）採同一檔先中後英，以 `<a id="zh-tw"></a>`、`<a id="english"></a>` 分段，檔首放切換連結。
- **譯本**：本檔只寫正體中文，英文譯本是 `docs/agents/rules.en.md`（標題結構須與本檔相同，不屬於雙語集合）。
- 修改雙語集合任一語言段落或本檔時，同 PR 同步另一語言；有出入時以**正體中文版為準**。其他文件只寫正體中文。
- `scripts/bilingual.py` 檢查錨點、切換連結與標題結構（含譯本）；語意對應靠 review。

## 驗證指令

```bash
python3 -I scripts/validate.py                                       # 快速單輪驗證（YAML、schema、catalogs）
python3 -I scripts/ci_validate.py --trusted <main-worktree>          # PR 必跑三輪驗證（詳見 docs/agents/workflow.md）
uv run --project examples/vulnapp uvicorn app.main:app --port 8000   # 啟動靶場
```

## Agent skills

- **開 issue／讀 spec／留言** → `docs/agents/issue-tracker.md`（GitHub Issues `chinchiang/MultiAgentDelta`，用 `gh`）
- **新增或修改 issue 標籤** → `docs/agents/triage-labels.md`
- **命名／領域詞彙／ADR／architecture review** → `GLOSSARY.md` 與 `docs/adr/`（single-context，見 `docs/agents/domain.md`）
- **寫程式／重構／`/code-review`** → `CODING_STANDARDS.md`
- **實作 ticket／開 PR／合併** → `docs/agents/workflow.md`（步驟、評測比對、CI 閘門判準與常見坑）
