# 01 G0 威脅建模（設計期前置）

| 項目 | 值 |
|---|---|
| 閘門 ID | `G0` |
| 性質 | 設計期、人工為主、文件化產出；不是自動掃描 |
| 設定 | `vibesec.yaml` → `gates.g0_threat_model`（`methodologies`、`lethal_trifecta_check: required`（鎖定值））、`project.threat_model`、`risk_tier` |
| 輸入模板 | `docs/templates/threat-model.yaml`（符合 `schemas/threat-model.schema.json`） |
| 輸出模板 | `docs/templates/g0-report.md` |
| 負責 | AppSec / 治理（主持）、架構師（填寫）、Red Team（挑戰） |

## 對抗成因

G0 對抗的是 Vibe Coding 的兩個結構性問題：

1. **上下文破碎**：AI 每次只看得到一個檔案、一個函式、一個 prompt，看不到資料從哪裡來、流經哪些元件、最後存到哪裡。信任邊界對模型是隱形的，所以它會把「使用者輸入」「LLM 輸出」「外部網頁」一律當成可信字串處理。
2. **Agent 過度代理**：為了讓功能「能動」，AI 傾向要最大權限：直連正式資料庫、拿 service_role key、掛上 `execute_sql` 工具。Replit AI Agent 刪除正式資料庫並生成 4000 筆假資料（OWASP LLM06 Excessive Agency）就是沒有在設計期劃定 Agent 能力邊界的結果。

G0 的角色是在寫第一行程式碼前，把這兩件事變成**明文**：資料流圖、信任邊界、Agent 能力盤點、風險分級。沒有這份明文，後面六道閘門不知道該掃多深、哪些控制 `not_applicable`。

## 觸發時機與性質

G0 在下列時機由人主持（以前寫在 `vibesec.yaml` 的 `trigger`，沒有程式讀取，#386 移到這裡）：

| 觸發 | 說明 | 產出要求 |
|---|---|---|
| `design` | 新系統 / 新服務設計 | 完整 threat-model.yaml + g0-report.md |
| `major_change` | 重大架構變更：新增對外介面、新增資料儲存、改變驗證方式、新增第三方整合 | 更新受影響的 flows / trust_boundaries / threats，重算 risk_tier |
| `agent_introduction` | 導入 LLM Agent、MCP 伺服器、新工具，或既有 Agent 新增能力 | 更新 `agents[]`，重跑 Lethal Trifecta 檢驗 |

性質：**阻擋性文件閘門**。`project.threat_model` 指向的檔案不存在或不符 schema → G0 狀態 `incomplete`。檔案不存在時 `status_reason` 以 `threat model missing` 開頭並列出找過的路徑；不符 schema 時寫明第一個 schema 錯誤與位置。harness 不得把 `risk_tier` 當成已決定；本機／harness 執行 `g0_threat_model.py` 時 incomplete 回傳 exit 2；CI 內 G0 由 `repo-validate`（`validate.py`）檢查（錯誤為 exit 1），G0 不在 `incomplete_gate_is_blocking_in_enforce`（目前僅 G1、G2）清單內。

## 核心任務

### 1. 回答四個問題（OWASP Threat Modeling / Threat Modeling Manifesto）

| 問題 | 在 threat-model.yaml 的落點 |
|---|---|
| 我們在做什麼？（What are we working on?） | `system`、`assets[]`、`components[]`、`flows[]`、`trust_boundaries[]` |
| 會出什麼錯？（What can go wrong?） | `threats[]`（category 為 STRIDE / LINDDUN 類別或 `MAESTRO-Lx`） |
| 如何處理？（What are we going to do about it?） | `threats[].mitigation`、`threats[].gate`（由哪道執行閘門驗證）、`agents[].mitigations` |
| 做得夠好嗎？（Did we do a good enough job?） | `risk_tier` + `risk_tier_rationale`、`decisions[]`；之後由 G1–G6 的 coverage 回答 |

### 2. 選方法論（`methodologies`）

| 方法論 | 適用 | 類別 |
|---|---|---|
| **STRIDE** | 一般 Web / API 應用（預設） | Spoofing、Tampering、Repudiation、Information disclosure、Denial of service、Elevation of privilege |
| **LINDDUN** | 處理個資（`data_sensitivity: pii` 或 `sensitive_pii_or_secrets`）時加入 | Linking、Identifying、Non-repudiation、Detecting、Data disclosure、Unawareness、Non-compliance |
| **MAESTRO** | 含 LLM / Agent（`components[].kind` 有 `llm`、`agent`、`tool`、`mcp_server`、`vector_store`）時必選 | 七層，見第 6 節 |

### 3. 畫 DFD 與信任邊界

每條 `flows[]` 寫清楚 `from / to / data / protocol / authenticated / crosses_boundary`。對 Vibe Coding 應用特別要畫出的四條流：

```
[瀏覽器] ──HTTP(JWT)──► [API] ──SQL──► [DB]
                          │
                          ├──prompt──► [LLM] ──completion──► [API]   ← LLM 輸出是「不可信輸入」，跨邊界
                          │
                          └──tool call──► [Agent tools] ──► [外部 API / DB 寫入 / shell]   ← 對外通訊能力
[外部文件 / 網頁 / Email] ──RAG──► [vector_store] ──context──► [LLM]   ← 不受信任內容進入 prompt
```

信任邊界至少三條：`internet ↔ app`、`app ↔ data`、`app ↔ llm/agent`。LLM 與 Agent 自成一個區域（zone），因為模型輸出可被間接注入操控。

### 4. 風險分級決策樹（暴露面 × 資料敏感度 × Agent 能力）

對應 schema 欄位：`system.exposure`（`internal | partner | public`）、`system.data_sensitivity`（`none | business | pii | sensitive_pii_or_secrets`）、`agents[]`（能力與 mitigations）。

```
START
 ├─ system.exposure == internal
 │    └─ data_sensitivity ∈ {none, business} 且 agents == [] 且 contains_llm == false ──► L1
 │    └─ 否則 ──► 往下
 ├─ data_sensitivity ∈ {pii, sensitive_pii_or_secrets}
 │    └─ exposure ∈ {partner, public} 且 任一 agent 的 can_communicate_externally == true
 │         且 high_impact_tools 非空 ──► L3
 │    └─ 否則 ──► L2（建議 L3 若 sensitive_pii_or_secrets）
 └─ 其餘（對外或處理業務資料的一般企業應用）──► L2
```

決定後寫入 `threat-model.yaml.risk_tier` 與 `vibesec.yaml.risk_tier`，並填 `risk_tier_rationale`。本機或 harness 執行 `scripts/g0_threat_model.py` 時，兩處不一致（目標是本 repo 時才比對 `vibesec.yaml`）或宣告值低於推導值，G0 都是 `fail`。CI 的 `scripts/validate.py` 遇到兩處不一致只發警告，也不比對推導值。

### 5. 致命三要素（Lethal Trifecta）硬規則

Simon Willison 定義的三要素，對應 `agents[]` 三個布林欄位：

| 要素 | 欄位 | 例子 |
|---|---|---|
| 存取私有資料 | `accesses_private_data` | 讀使用者待辦、客戶資料、內部文件、環境變數 |
| 暴露於不受信任外部內容 | `exposed_to_untrusted_content` | 網頁、Email、PDF、外部 JSON、使用者上傳、RAG 來源 |
| 對外通訊或執行能力 | `can_communicate_externally` | 發 HTTP、寫 DB、呼叫外部 API、執行指令、送 Email |

**硬規則**（`lethal_trifecta_check: required`）：三者皆 `true`，而且沒有切腳的 mitigation 通過驗證（`scripts/g0_trifecta.py` 的 `verify_mitigation`）→ G0 `fail`，設計不得放行；必須在設計期**切斷至少一隻腳**並記錄 `trifecta_leg_cut`：

| 切哪隻腳 | `mitigations` 值 | 做法 |
|---|---|---|
| 對外通訊 | `sandbox` | Agent 在無網路 / 唯讀檔案系統的沙箱執行 |
| 對外通訊 | `egress_allowlist` | 出向只允許列舉的網域與方法（例如只能呼叫公司內部 API） |
| 對外通訊 | `tool_allowlist` | 工具 allow-list，移除寫入 / 刪除 / shell / 任意 HTTP（見 docs/05） |
| 私有資料 | `read_only_data` | 只給唯讀、去識別化或範圍限定（當前使用者）的資料 |
| 不受信任內容 | `no_untrusted_input` | 不讓外部文件 / 網頁進入同一個上下文；或先經結構化擷取 |
| （補償） | `human_in_the_loop` | 高影響動作需人工確認；**不算切腳**，只能與上列之一並用 |

切腳的 mitigation 要以證據證明**真的切斷那隻腳**，規則表在 `config/g0/leg-cuts.yaml`（#535、#718）：

- **對外通訊**：`deny` 要涵蓋整個 `Bash`（或 `Bash(*)`）、`WebFetch`、`WebSearch`。只擋前綴（例如 `Bash(curl *)`、`Bash(wget *)`）不算：`python -c`、`bash -c` 仍能外傳。與對外通訊無關的 `deny`（例如 `Bash(rm *)`）也不算。MCP 的對外工具無法枚舉，規則表不檢查；這是已知限制，宣告是否屬實仍屬人工／LLM 審查。
- **私有資料**：資料範圍不是 `permissions` 能表達的，規則表的 `private_data` 沒有 `deny_all_of`，以 `claude_permission` 宣告切這隻腳一律不採信、維持 blocking。要切這隻腳，改用 `container_isolation` 證據（見下方「自動化作法」）：agent 在看不到主機任何檔案的容器裡執行，只從主機傳入規則表 `private_data.container_isolation.env_allowlist` 列出的環境變數（規則表沒有這份允許清單時一律不採信；本 repo 的清單預定只列 #701 的兩把權限有上限的憑證 `GH_TOKEN`、`ANTHROPIC_API_KEY`，另以獨立 PR 加入）。`accesses_private_data` 仍寫 `true`（沒有隔離時這個能力本來就存在），以 `trifecta_leg_cut: private_data` 加上經驗證的 `read_only_data` 切腳；改寫成 `false` 會讓證據完全不被檢查。
- **不受信任內容**：上下文隔離不是 `permissions` 能表達的，規則表沒有列這隻腳，以 `claude_permission` 宣告切這隻腳一律不採信，維持 blocking。
- 規則表讀不到或結構不對 → 切腳不採信（fail-closed），而且缺的證據要看得到：G0 閘門結果把規則表列為未完成項目寫進 `status_reason`（有 blocking 發現時狀態是 `fail`，否則 `incomplete`），`g0_trifecta.py` 獨立 CLI 與 `validate.py` 記 incomplete、不判定。判定時讀本 repo（CI 為 default branch）的版本；`scripts/validate.py` 檢查受驗樹版本的結構。

暫時無法切腳時，只能由人類在獨立 PR 於 `config/policy/blocking-policy.yaml` 加上**有到期日**的例外（已接受風險）：G0 例外必須寫明 `agent_id`（只寫 `path_glob` 不套用，避免連同之後新增的 agent 一起放行），只對本 repo 的威脅模型生效；PR 若改了該 agent 的條目（例如新增工具），條目與 default branch 版本不同，例外就不套用（#163，見 docs/10）；命中時發現降為 advisory 但保留，`validate.py` 每次以警告列出，到期後自動恢復 blocking。

控制 ID：`VS-G0-LETHAL-TRIFECTA`；由 G4（靜態確認 allow-list / HITL）與 G6（間接注入是否真的觸發外連）驗證。

### 6. 文件化安全決策

`decisions[]` 記錄每個被接受的風險與理由（例如「staging 開啟 Swagger UI，正式關閉」）。這同時滿足 ASVS 5.0 的文件化安全決策（`ASVS5-V15.1`、各章 x.1 文件化節如 `ASVS5-V2.1`、`ASVS5-V13.1`）與 ISO 27001:2022 的風險處置紀錄；NIST AI RMF 1.0 的 **Map** 功能（盤點情境、能力、影響、風險容忍度）由 `system`、`agents[]`、`risk_tier_rationale` 共同覆蓋。

## 自動化作法

G0 本身是人工活動，但 harness 做四件確定性檢查：

1. `project.threat_model` 存在且通過 `schemas/threat-model.schema.json` 驗證（`python3 scripts/validate.py`）。
2. Lethal Trifecta：對每個 `agents[]` 計算三布林；全 true 且沒有任何「切腳」mitigation 通過驗證 → finding `rule_id: vibesec.g0.lethal-trifecta-open`（`control_id: VS-G0-LETHAL-TRIFECTA`，policy blocking）。**只宣告 mitigation 名稱不算數**：三要素全成立的 agent，mitigation 必須在 `mitigation_evidence` 附可驗證證據（支援五種類型：`claude_permission`、`k8s_network_policy`、`container_sandbox`、`container_isolation`、`tool_allowlist`，皆須指向受驗樹內一般檔案，拒絕 symlink 與跳出 repo，#382；無可解析設定檔的雲端主控台設定維持 fail-closed，須以 IaC 入庫或走人工例外）：
   - `claude_permission`：列出的規則必須出現在該 Claude Code 設定檔的 `permissions.ask`／`deny`；**切腳的 mitigation 只採信 `deny`**——`ask` 是執行前問人，本質上就是 `human_in_the_loop`，不算切腳；而且 `deny` 要涵蓋 `config/g0/leg-cuts.yaml` 對該腳要求的規則（見 §5）；`human_in_the_loop` 另須以 `covers` 把 agent 的每個 `high_impact_tools` 對到至少一條規則。
   - `k8s_network_policy`（適用於 `egress_allowlist`／`sandbox`）：解析 K8s `NetworkPolicy` YAML（多文件可附 `name`），驗證 `policyTypes` 含 `Egress` 且 `egress` 為空清單或每條規則的 `to` 皆非空且不含 `0.0.0.0/0`／`::/0`。
   - `container_sandbox`（適用於 `sandbox`／`egress_allowlist`）：解析 `docker-compose*.yml` 或 K8s Pod／Deployment YAML，驗證指定 `target` 具備 `network_mode: none`（`egress_allowlist` 必備），或 `read_only: true`／`readOnlyRootFilesystem: true` 搭配 `cap_drop: [ALL]`。
   - `container_isolation`（只適用於 `read_only_data`，#718）：解析 docker compose YAML，以**允許清單**驗證指定 `target`（service）看不到主機的私有資料。compose 的鍵太多，黑名單一定會漏（code review 實測 `device_cgroup_rules`、`develop.watch`、`build.ssh` 都能繞過），所以未列入允許清單的鍵一律不採信；未支援的空值鍵通常視同沒寫。`env_file` 即使為空也不採信。拒絕循環參照、錯誤型別的掛載及安全選項。條件：
     - **compose 檔**：頂層鍵只限 `services`、`volumes`、`networks`、`name`、`version` 與 `x-` 擴充欄位（`include`、`secrets`、`configs` 會帶入其他檔案）；compose 檔旁邊不得有 `.env`（會被讀來展開變數，也能設 `COMPOSE_FILE` 合併其他檔案）或 `compose.override.*`／`docker-compose.override.*`（會自動合併）。
     - **service**：鍵只限 `g0_trifecta._SERVICE_KEYS`（`privileged`、`cap_add`、`devices`、`device_cgroup_rules`、`env_file`、`volumes_from`、`secrets`、`configs`、`extends`、`develop`、`cgroup`、`runtime`、`userns_mode` 等都不在內）；`environment` 以外的任何值都不得含 `$`（變數展開後的值無法從 repo 驗證）；`pid`、`ipc`、`network_mode` 不得是 `host`，`pid`、`ipc` 也不得共用其他容器（`service:`／`container:`，可經 `/proc` 讀到那個容器的檔案）；`security_opt` 只能是 `no-new-privileges`。
     - **build**：鍵只限 `context`、`dockerfile`、`target`（`args`、`ssh`、`secrets`、`additional_contexts` 會帶入主機的環境變數、金鑰或目錄）；`context` 必須是 repo 內的子目錄（repo 根目錄會把未進版控的檔案送進 image）。 明確設定的 context 必須是非空字串。Dockerfile（預設為 `Dockerfile`）以建置目錄為基準，解析後必須是該目錄內存在的一般檔案。
     - **掛載**：沒有任何 bind mount（`volumes` 只能是 named volume、匿名 volume 或 tmpfs；來源以 `/`、`.`、`~` 開頭、`type: bind`、含反斜線的規格都不採信）；用到的 named volume 必須在頂層 `volumes` 宣告，宣告只能有 `driver: local` 與 `labels`（`driver_opts` 可綁主機路徑，`external`、`name` 會接上 compose 之外建立的 volume）。
     - **環境變數**：只能是規則表 `private_data.container_isolation.env_allowlist` 上的名稱，值只能留空或寫成同名的 `${KEY}`（不得寫死值或改名傳入）。規則表讀不到或沒有允許清單 → 不採信。
     - 已知限制：主機環境變數 `COMPOSE_FILE`、`docker compose -f` 額外指定的檔案無法從 repo 驗證，宣告是否屬實仍屬人工審查。
   - `tool_allowlist`（適用於 `tool_allowlist`／`read_only_data`）：解析 JSON／YAML 設定檔並依點號路徑 `field` 讀取非空工具白名單，驗證不含任何高危／高影響工具（`scripts/high_impact_tools.py` 或 agent 宣告的 `high_impact_tools`）。
   至少一項**切腳**的 mitigation（§5 表格中 `human_in_the_loop` 以外者）通過驗證才不報——`human_in_the_loop` 不算切腳，只有它通過驗證仍報。`trifecta_leg_cut` 同樣只是宣告：宣告了哪隻腳，就必須有切該腳的 mitigation（對外通訊：`sandbox`／`egress_allowlist`／`tool_allowlist`；私有資料：`read_only_data`；不受信任內容：`no_untrusted_input`）通過驗證，否則照報。決定性部分由 `scripts/g0_trifecta.py` 實作，`scripts/validate.py` 對 `project.threat_model` 執行（命中即錯誤、CI 失敗）；它只判斷模型的宣告，宣告是否屬實（mitigation 是否真的生效）仍屬人工／LLM 審查。G0 閘門結果中 `VS-G0-LETHAL-TRIFECTA` 的控制狀態：有未切斷的 agent → `fail`；`agents[]` 為空 → `not_applicable`（理由：威脅模型沒有宣告任何 agent），不記 `pass`，因為沒有可評估的對象不等於已確認切斷（#378）；其餘（每個 agent 都已切腳，或沒有一個三要素全成立）→ `pass`。
3. `risk_tier` 一致性：threat-model 與 `vibesec.yaml` 相同；且宣告值不得低於決策樹推導值（宣告 L1 但有 `public` 暴露 → fail，附推導路徑）。以上由 `scripts/g0_threat_model.py` 判定；CI 的 `scripts/validate.py` 只檢查兩處一致（不一致時警告），不比對推導值。
4. 覆蓋對照：每條 `threats[].gate` 指向的閘門必須 `enabled: true`（否則 `vibesec.g0.threat-gate-disabled`；`gate: null` 不檢查）；`contains_llm: true` 但 methodologies（威脅模型的 `system.methodologies`；目標是本 repo 時另看 `vibesec.yaml` 的 `gates.g0_threat_model.methodologies`）無 MAESTRO → `vibesec.g0.maestro-missing`；`exposure: public` 但 `threats[]` 為空 → `vibesec.g0.threats-empty-public`。三者政策檔未列，依 `scripts/vibesec_policy.py` 的 `vibesec.*` 預設為 advisory（只計數、不擋）；control 為 `ASVS5-V15.1`。
5. 交叉核對 agent 訊號（#380）：威脅模型的 `agents`、`components` 是自述；`scripts/g0_threat_model.py` 另外掃描受驗樹（追蹤中檔案的暫存副本），找出顯示系統含有 agent 或 LLM 的證據，也就是 **agent 訊號**：
   - **agent 工具註冊**：`@tool`、`register_tool`、`tools=[…]`（單行或跨行）、`server.tool("…")`、Vercel AI SDK 的 `tool({…})`、LangChain 的 `Tool(name=…)`；#575 起另認 OpenAI Agents SDK 的 `@function_tool`、MCP TypeScript SDK 的 `server.registerTool("…")`、Anthropic 的工具定義 dict（`{"name": …, "input_schema": …}`）與 OpenAI function calling 的 `{"type": "function", "function": {"name": …}}`。樣式在 `scripts/agent_signals.py`，跟 G4 的 allow-list 檢查是同一份；範圍是 `.py`／`.ts`／`.js`。
   - **LLM SDK 相依套件**：相依清單出現 `config/g0/llm-sdk-packages.yaml` 列的套件，例如 `openai`、`anthropic`、`@ai-sdk/*`、`langchain*`。清單經 `scripts/g1_manifests.py` 解析，**只認 npm／PyPI**；其他生態系的清單不是訊號來源（不記 incomplete），尚無解析器的鎖定檔（例如 `yarn.lock`）也不讀。名單一律從本 repo 讀，不從受驗樹讀。
   - **MCP 程式碼或設定**：mcp SDK 的 import、`@modelcontextprotocol/` 套件、`mcpServers` 設定鍵。樣式同樣在 `scripts/agent_signals.py`，範圍跟 G4 的 MCP 檢查相同。
   - **不算訊號**：開發用的 agent 設定，也就是 `.claude/`、`.cursor/`、`.vscode/` 底下的檔案與 `.mcp.json`；`AGENTS.md` 等 markdown 本來就不掃。它們描述的是「誰在寫這份程式」，不是「這個系統裡有沒有 agent」。`node_modules/`、`.git/`、`_trusted/` 略過；symlink 不跟隨（副本本來就不含 symlink）。

   受驗樹有任何一類訊號，模型卻沒有任何 `agents`，也沒有 `kind` 為 `llm`／`agent`／`mcp_server`／`tool` 的元件 → `vibesec.g0.model-tree-mismatch`（`control_id: VS-G0-LETHAL-TRIFECTA`，policy blocking），發現列出每類訊號的前幾個位置。同時：
   - `VS-G0-LETHAL-TRIFECTA` 記 `fail`，理由是「受驗樹有 agent 訊號，但模型沒有宣告 agent」，不記 `not_applicable`；
   - 第 3 項的決策樹改用「自述含 LLM，或受驗樹有訊號」，從嚴推導，所以推不出 L1，推導路徑會註明「受驗樹有 agent 訊號，視為含 LLM」。

   只比對有無，不逐一比對工具名稱。**誤報時**（例如測試 fixture 裡的 `@tool`），不另設排除機制：在模型宣告對應的元件（`kind: agent`／`tool`／`llm`／`mcp_server`）即可確認。真的是 agent 的話，要宣告在 `agents[]`，三要素與分級才會評估到它；只宣告元件，只是確認「已知道有這個東西」。名單讀不到或格式不符，或受驗樹有檔案讀不到 → 交叉核對未完成，閘門記 `incomplete`（AGENTS.md 規則 2），其餘檢查照常判定；模型沒有宣告 agent 時，`VS-G0-LETHAL-TRIFECTA` 記 `untested`。本 repo 的 CI 不執行這項：validate 只跑第 2 項的 `g0_trifecta`。

本機 / harness：`python3 scripts/g0_threat_model.py [--target <dir>] [--threat-model <file>] --out-dir reports/raw/G0 --gate reports/gates/G0.json` 執行上面第 1–5 項並產出 G0 gate JSON（第 3 項的決策樹以 `derive_tier()` 實作，推導路徑寫進 `g0-findings.json`）。`--target` 指向其他專案時：

- 模型依序取 `--threat-model`（可放在目標之外）→ 目標 `vibesec.yaml` 的 `project.threat_model` → 目標的 `docs/threat-model.yaml`；找不到 → `incomplete`，不得拿本 repo 的模型代替。
- 模型與 `mitigation_evidence` 的證據檔從目標「追蹤中檔案」的暫存副本讀，不跟隨 symlink——否則目標可把 `.claude/settings.json` 指向操作者本機的設定，讓 mitigation 看似已落實。
- `vibesec.g0.lethal-trifecta-open` 的 tier 一律取本 repo 的 `blocking-policy.yaml`（`scripts/g0_trifecta.py` 不讀被檢查專案的政策檔）。
- 外部專案沒有可對照的 `vibesec.yaml`，只檢查「宣告值不低於推導值」；G1–G4 仍以本 repo `vibesec.yaml` 的 `risk_tier` 計算 tier（`tier_overrides` 只升不降，結果偏嚴），差異寫進 `status_reason`。

LLM 輔助（非裁決）：harness 可請 `architecture` reviewer 依 DFD 提出遺漏的威脅候選，標 `evidence_grade: E0/E1`，由人決定是否收進 `threats[]`。

**支援範圍**：威脅模型是 YAML（`schemas/threat-model.schema.json`），與受測專案的程式語言無關。切腳的可驗證證據支援 `claude_permission`、`k8s_network_policy`、`container_sandbox`、`container_isolation`、`tool_allowlist` 五種（#382、#718）；無可解析設定檔的雲端主控台設定維持 fail-closed。

## 工具與設定檔

| 用途 | 檔案 / 工具 |
|---|---|
| 威脅模型輸入 | `docs/templates/threat-model.yaml`、`schemas/threat-model.schema.json` |
| 報告 | `docs/templates/g0-report.md` |
| 分級參數 | `vibesec.yaml` → `risk_tier`、`gates.g0_threat_model` |
| agent 訊號 | `scripts/agent_signals.py`（工具註冊、MCP 樣式）、`config/g0/llm-sdk-packages.yaml`（LLM SDK 名單） |
| MAESTRO 對照 | `config/catalogs/maestro-layers.yaml` |
| 畫圖（可選） | OWASP Threat Dragon、pytm（程式化 DFD）、draw.io；圖檔可自行放在 `docs/threat-models/`（目錄尚未建立） |

## 阻擋政策

| 條件 | 結果 |
|---|---|
| threat-model 缺失 / 不符 schema | `incomplete`（本機執行 exit 2；CI 由 validate.py 檢查，不在 enforce 擋 merge 清單） |
| Lethal Trifecta 全 true，且沒有切腳的 mitigation 通過驗證 | `fail`（blocking） |
| `risk_tier` 兩處不一致或低於推導值 | `fail`（`g0_threat_model.py`；CI 的 `validate.py` 只警告） |
| `contains_llm: true` 但未用 MAESTRO（`vibesec.g0.maestro-missing`） | advisory |
| `threats[]` 為空但 exposure 為 public（`vibesec.g0.threats-empty-public`） | advisory（要求至少列 STRIDE 六類各一） |
| `threats[].gate` 指向未啟用的閘門（`vibesec.g0.threat-gate-disabled`） | advisory（政策檔未列，`vibesec.*` 預設） |
| 受驗樹有 agent 訊號、模型卻沒有 agent，也沒有 llm／agent／mcp_server／tool 元件（`vibesec.g0.model-tree-mismatch`） | `fail`（blocking；2026-11-28 人類決策，#328） |
| agent 訊號未能完整核對（名單或檔案讀不到） | `incomplete` |

## 風險分級 → 閘門深度

| `risk_tier` | 啟用閘門 | 深度要求 | 工具組合（docs/11） |
|---|---|---|---|
| **L1** 純內部、不含 LLM、不處理個資 | 閘門不因 L1 跳過；G1、G2 以外閘門（含 G0）的規則降為 advisory、發現保留（`applies_only_to_gates`，見 docs/08 ApplyPolicy） | G1 冷卻期 + 黑名單；G2 全歷史 | 全開源：Semgrep CE + Trivy + Gitleaks |
| **L2** 對外或處理業務資料 | G1–G6 全開 | G3 需跨檔污點（Semgrep Pro 或夜間 CodeQL）；G5 需雙帳號 BOLA；G6 五項檢查 | 建議組合（非本 repo 現況，現況為 Semgrep CE、CodeQL、Checkov、Trivy、ZAP、promptfoo、garak）：Semgrep Pro / CodeQL + Socket / DevSentinel + Trivy + Burp Suite Pro + PyRIT / promptfoo |
| **L3** 對外 + 個資 / 商業機密 + 高權限 Agent | G1–G6 全開且深度加倍 | 正式威脅建模（VibeSec L3 要求；ASVS 5.0 已移除 4.0 獨立威脅建模章節、改分散於各章與 V15.1）；委外滲透；商用 AI 紅隊平台；沙箱隔離 + HITL 為必要；`review.min_families_for_high_risk` 建議提高到 3 | 建議組合（規劃，非現況）：Checkmarx / Snyk + SonarQube AI Code Assurance + 商用 DAST + 委外滲透；對齊 EU CRA / ISO 27001 |

## MAESTRO 七層對照表（CSA，2025 年 2 月）

| 層 | 名稱 | 威脅 | Vibe Coding 失守案例 | 閘門 |
|---|---|---|---|---|
| `MAESTRO-L1` | Foundation Models | 越獄、幻覺、輸出被當成可信 | 直接安裝模型推薦的不存在套件（Slopsquatting）；聊天機器人被越獄 | G6、G1 |
| `MAESTRO-L2` | Data Operations | RAG 來源植入指令、資料層無存取控制、向量庫投毒 | Supabase 未啟用 RLS 全表暴露；RAG 匯入的 PDF 含「ignore previous instructions」 | G4、G6 |
| `MAESTRO-L3` | Agent Frameworks | 工具缺 allow-list、System Prompt 寫死金鑰、MCP 工具描述投毒 | 通用 Agent 掛 `execute_sql`；金鑰寫在 prompt 模板；MCP 未用 RFC 8707 | G4、G2 |
| `MAESTRO-L4` | Deployment & Infrastructure | Agent 對正式 DB 破壞性權限、IaC 未強制 IMDSv2、容器 root | Replit 刪庫；AI 生成 Terraform 省略 `metadata_options` | G3、G4 |
| `MAESTRO-L5` | Evaluation & Observability | 缺稽核日誌、未設用量限制（Denial of Wallet） | 聊天端點無 Token 配額；工具呼叫未記錄 | G6、治理監控 |
| `MAESTRO-L6` | Security & Compliance | 橫跨各層的縱向安全控制與合規缺口（前端防禦假象、單層授權繞過、合規證據缺失） | Base44 以 app_id 當校驗；CVE-2025-29927 middleware 繞過 | G4、G5 |
| `MAESTRO-L7` | Agent Ecosystem | Agent 與人類／工具／其他 Agent 互動與生態系治理風險（過度信任 AI、Rules File Backdoor、本機 AI CLI 供應鏈濫用） | Nx s1ngularity / Shai-Hulud；`.cursorrules` 零寬字元；Perry et al. 的 automation bias | G0、G1 |

機讀版：`config/catalogs/maestro-layers.yaml`。每個 `components[]` 可填 `maestro_layer`（1–7），標示元件所屬的 MAESTRO 層。目前沒有任何腳本讀取這個欄位，只供人工與 LLM 審查參考。

## 對應控制（ASVS、CWE、LLM Top 10、MAESTRO）

| 類型 | ID | 說明 |
|---|---|---|
| ASVS 5.0（節層級，自編） | `ASVS5-V15.1` | 安全編碼與架構文件：威脅建模、文件化決策 |
| ASVS 5.0 | `ASVS5-V2.1`、`ASVS5-V5.1`、`ASVS5-V8.1`、`ASVS5-V13.1` | 各章文件化節：輸入驗證規則、檔案規範、授權矩陣、環境組態差異 |
| vibesec | `VS-G0-LETHAL-TRIFECTA`、`VS-G0-RISK-TIER` | 三要素切腳、分級已決定 |
| CWE | `CWE-250`（過度權限）、`CWE-1427`（LLM prompt 輸入未中和） | G0 威脅條目常對到的根因 CWE，正式 CWE 由執行閘門填 |
| LLM Top 10 2025 | `LLM06:2025` Excessive Agency、`LLM01:2025` Prompt Injection、`LLM03:2025` Supply Chain | Agent 能力盤點直接對應 |
| MAESTRO | `MAESTRO-L1`–`MAESTRO-L7` | 見上表 |
| 合規 | NIST AI RMF 1.0 Map；ASVS 5.0.0 文件化安全決策（V15.1）與 VibeSec L3 正式威脅建模；ISO 27001:2022 風險評鑑與處置紀錄 | 以 `decisions[]` 與 g0-report 為證據 |

ASVS ID 為 vibesec 自編到節，非官方需求編號（見 `config/catalogs/asvs-5.0-controls.yaml` 免責）。

## 驗證方式

1. **Schema 驗證**：`python3 scripts/validate.py` 對 `project.threat_model` 跑 `threat-model.schema.json`。
2. **Trifecta 單元測試**：`evals/` 內含正例（三 true 無 mitigation → fail）與反例（三 true，且切腳的 mitigation 在 `mitigation_evidence` 附 `deny` 證據、以 `covers` 涵蓋每個高影響工具 → pass，見 `g0-trifecta-neg-02`）。
   agent 訊號另有 `evals/cases/g0/g0-modeltree-*`（`g0-model-tree` 執行器：工具註冊、LLM SDK、MCP 三個正例；模型已宣告 agent、只有開發用設定兩個反例）。
3. **分級一致性**：以 `system.exposure × data_sensitivity × agents` 重算，與宣告值比對。
4. **人工審查**：AppSec 與 Red Team 各一人簽核 g0-report.md；分歧記錄為少數意見，不多數決（AGENTS.md 規則 6）。
5. **下游回饋**：G1–G6 的 `coverage[]` 中每個 `control_id` 應能回溯到 `threats[].gate`；G6 若證實間接注入可外連，而 G0 宣稱已切斷 `external_comms` → 回頭把 G0 標 `fail` 並重審。

## 常見錯誤

- 把「有 HITL」當成已切斷三要素：HITL 是補償，不是切腳。
- 把 LLM 輸出畫在信任邊界內：模型輸出必須視為不可信輸入（這也是 G3 污點來源包含 LLM 輸出的理由）。
- `risk_tier` 只寫在 vibesec.yaml、threat-model 沒更新：本機 G0 會 fail，CI 只警告。
- 用模型自評信心當證據等級：模型提出的威脅一律 E0/E1，人工確認後才升級（AGENTS.md 規則 5）。
