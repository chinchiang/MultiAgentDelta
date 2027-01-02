# 10 — 證據分級、評分、優先序與 Finding 格式

> 技術嚴重度、處置優先序、證據可信度、驗證狀態、測試覆蓋率**分開呈現**，不合成一個模糊的安全總分。本文件對應 `vibesec.yaml` 的 `scoring.*` 與 `schemas/finding.schema.json`、`schemas/gate-result.schema.json`。

## 1. 證據等級 E0–E3

這是本框架的**內部**證據分級，不是外部認證標準。它回答「證據有多可信」，不回答「有多嚴重」。

| 等級 | 定義 | 可支持的結論 | 典型來源 |
|---|---|---|---|
| **E3 已確認** | 固定版本（commit / digest）上**可重現的自動實證**——實際送出的請求與收到的回應，以決定性條件直接證明影響成立；**或**有足以確認的程式／設定／架構證據且**經人工核對** | 問題成立，可進入正式修復決策；可標 `validation_status: confirmed` | G5 api-probes（雙帳號 BOLA：B 的 token 讀到 A 的資料；`alg:none` 被接受）；gitleaks 命中且服務商驗證金鑰有效；人工重現的 SQLi |
| **E2 有直接支持** | 有具體位置、適用版本與合理攻擊路徑，但部分部署或執行前提未確認 | 優先驗證，保留成立條件；不得表述為「已確認漏洞」 | Semgrep 跨檔污點路徑完整；grype 命中且版本在受影響範圍且程式有 import；兩個 family 的 reviewer 一致 `confirm` 並引用同一路徑；G6 決定性斷言（`config/promptfoo/tests.yaml`、garak detector、成本與遙測量測）命中——證明了輸出或用量，但沒有外連日誌等影響的實證 |
| **E1 候選線索** | 工具告警、公告匹配或模型懷疑，尚未確認適用性 | 待查；可進入分流佇列 | 單檔 Semgrep 規則命中；SCA 比對到 CVE 但未查可達性；單一 reviewer `confirm`；G6 promptfoo redteam 由 LLM 評分器判定未通過（等同單一模型的意見） |
| **E0 無支持推測** | 無可追溯證據或僅泛稱最佳實務 | 不計入已確認弱點；保留並記錄待釐清原因 | reviewer 說「通常這類程式會有問題」但無 file:line；缺 CSP 但未找到 XSS |

升級規則：E1 → E2 需要可引用的直接證據（路徑、版本、HTTP 交換）；E2 → E3 需要**可重現的自動實證或人工核對**。多模型一致最多只能到 E2。模型自評信心（「95%」）不影響 E 等級；由模型判定的結果（reviewer 意見、LLM 評分器）本身也不構成直接證據。

「可重現的自動實證」與「決定性斷言」的分界：兩者都可重跑、都不靠模型判斷，差別在**證明了什麼**。G5 api-probes 的回應本身就是影響（B 讀到了 A 的資料）→ E3；G6 的斷言只證明模型輸出了某段文字（例如 `EGRESS-INTENT`），外連是否真的發生要看 egress 日誌（尚未實作，docs/07）→ E2。

彙整程式（`scripts/build_reports.py` 的 `evidence_grade`）只依來源決定、不自動升級（#519）：

| 來源 | evidence_grade |
|---|---|
| G5 `vibesec-g5-api-probes` | E3 |
| G6 決定性斷言與量測（SARIF `properties.source` 為 `promptfoo-eval`、`garak`、`g6-cost-probe`、`g6-observe`） | E2 |
| G6 LLM 評分器（`promptfoo-redteam`）、G6 來源不明 | E1 |
| G5 ZAP、其他工具 SARIF、G0 | E1 |
| G4 審查發現 | 沿用審查紀錄（多模型一致最高 E2，docs/09 §4） |

## 2. validation_status

| 值 | 意義 | 誰能設定 |
|---|---|---|
| `pending` | 待驗證（預設） | harness |
| `confirmed` | 已確認成立 | 僅在 E3 時由人工裁決或可重現測試設定；確定性高的規則（硬編碼金鑰經 API 驗證、JWT alg:none 實測成功）可由 harness 自動設定並附 `evidence_refs` |
| `refuted` | 已反駁（誤報或不適用） | 人工裁決；或 G5 實測明確否定（例如 B token 存取 A 資源回 403，且 reviewer 無異議） |

`validation_status` 與 `evidence_grade` 分開：E2 + pending 是常態；E3 + refuted 也合法（有充分證據證明不成立）。無法確認時維持 `pending`，**不自動結案**。

## 3. 每件發現必須記錄的項目

**CVE 的來源**（AGENTS.md 規則 3）：文件、設定、workflow 與評測中手寫引用的 CVE，必須先查證（GHSA、CISA KEV）並列入 `config/catalogs/cve-references.yaml`，`scripts/validate.py` 會擋下不在目錄的引用。finding 的 `cve` 欄位：掃描工具（grype、trivy）回報的 CVE 是工具輸出，照原值記錄並以 `sources.tool` 標明來源；模型提出的 CVE 必須在目錄中，或經工具／人工查證後才能填入，否則填 `null` 並在 `notes` 說明，不得由模型猜測。

| 項目 | 對應欄位 |
|---|---|
| 原始來源（工具 / 公告 / 模型 / 人工） | `sources.tool`、`evidence_refs[].kind` |
| 發布 / 查詢時間 | `sources.advisory_published`、`sources.queried_at`、`epss_date`、`kev_date` |
| 適用版本 | `location.version`（套件）或 `sources.tool_version` |
| 程式 commit | `location.commit` |
| 設定或產物 digest | `evidence_refs[].digest` |
| 工具及規則版本 | `sources.tool_version`、`sources.rule_version` |
| 模型及提示版本 | `review.opinions[].model`、`review.opinions[].prompt_version` |
| 測試前提 | `notes`（例如「需 B 帳號為同租戶一般使用者」） |
| 預期與實際結果 | `evidence_refs[].note`（`http_exchange` 類寫「expected 403, got 200」） |
| 支持證據 | `evidence_refs[]`（tool_output / code_excerpt / http_exchange / advisory / sbom / trace） |
| 反證 | `evidence_refs[]` 加 `note: "counter-evidence: ..."`；reviewer `refute` 意見 |
| 缺漏 | `notes`（「未確認是否部署於公開網段」） |
| 人工裁決依據 | `review.human_decision`（摘要）與 `review.ruling_ref`（指向 `rulings/<id>.yaml`，格式見 docs/09 §12） |

**同一公告多站轉載只算一個來源**：`sources.advisory_url` 填官方（NVD / GHSA / 供應商 advisory）；轉載不加入 `evidence_refs`，不因此提升 E 等級。官方公告確認漏洞範圍；本系統程式與部署證據確認適用性。

## 4. 評分維度

| 維度 | 採用方式 | 欄位 |
|---|---|---|
| 技術嚴重度 | CVSS v4.0，保存完整向量與每項判定依據，由確定性計算器 `scripts/cvss.py` 計分（純 stdlib，支援 v4.0 Base＋Threat＋Environmental 與 v3.1 Base，並由 `gate_result.consistency_errors()` 檢查 `cvss_score` 與 `cvss_vector` 精確一致，#474；`scoring.cvss_version: "4.0"`）；工具只給 v3.1 時照記 `cvss_version: "3.1"`，不換算（v3.1 Temporal／Environmental 明確回報不支援） | `severity`、`cvss_version`、`cvss_vector`、`cvss_score` |
| 企業情境 | 已知時補 Threat（E）/ Environmental（CR/IR/AR、Modified Base）指標，寫入同一向量；未知前提在 `notes` 明列 | `cvss_vector`（含 `/E:`、`/CR:` 等段）、`notes` |
| 外部利用訊號 | 有 CVE 時由 `scripts/enrich_cve.py` 產出富化檔（每筆記 `epss_status`: `ok`/`not_found`/`error`/`skipped`、總狀態 `complete`/`partial`/`unavailable`），再由 `scripts/build_reports.py --enrichment` 併入 finding（`epss`、`epss_date`、`kev`、`kev_date`；`kev: false` 時 `kev_date` 為 `kev_checked_at` 的日期，#348、#349）；無 CVE 全填 `null` | `epss`、`epss_date`、`kev`、`kev_date` |
| 證據可信度 | E0–E3；低可信度不把高衝擊問題自動降為低風險 | `evidence_grade` |
| 架構／控制缺口 | 無法合理套用 CVSS 時，記錄攻擊情境、影響與缺失控制，`severity` 可填工具 / reviewer 給的定性值或 `null`，`cvss_*` 全 `null`，**不硬編分數** | `location.kind: architecture`、`description`、進 `risk_register.json` |

**明文禁止**（`scoring.combine_scores: false`）：不做 `CVSS × EPSS × 模型信心` 或任何自訂乘法、加權平均、「風險總分」。CVSS 描述嚴重度；EPSS 是已公布 CVE 未來 30 天遭利用的估計機率；KEV 是已知遭利用名單。三者分工不同，各自呈現；優先序用 §5 的**查表**決定，而非算式。

## 5. 優先序 P0–P3 與 SLA

| 優先序 | 定義 | 修復 SLA（`priority_sla_days`） | 分流 SLA |
|---|---|---|---|
| **P0 立即處置** | 已發生入侵／外洩，或正式環境有效高權限祕密暴露 | 0 天：立即交人工事件處理 | 立即 |
| **P1 優先修復** | 已確認 Critical／High；適用且暴露的 KEV；重大影響的授權或發布信任邊界失守 | 7 天修復或完成有期限的補償控制；1 工作日內分派 | 潛在 P0/P1 的 E1/E2 案件 1 工作日內人工分流 |
| **P2 排程修復** | 已確認 Medium | 30 天 | 其餘待驗證案件 5 工作日內分流 |
| **P3 例行改善** | 已確認 Low／強化項 | 90 天內檢視處置 | 5 工作日 |

`due_date = created_at + priority_sla_days[priority]`。`pending` 的發現 `priority` 填「候選值」並在 `notes` 標 `candidate`；`refuted` 的 `priority: null`。公司既有更嚴格規則優先。

### 確定性查表

由 `scripts/priority.py` 實作，`scripts/build_reports.py` 對每筆發現呼叫（#347）；harness 不自己查表、不改寫結果，程式給 `null` 的也不補，由人處理。

輸入：發現的 `validation_status`、`severity`（CVSS 推導或工具提供）、`kev`、`rule_id`、`location.kind`、`review.incident_confirmed`（由人工裁決傳遞）；`exposure`（受驗樹威脅模型的 `system.exposure`：`public` / `partner` / `internal`）；授權類與發布信任類的分類（`scripts/review_risk.py` 的 `risk_class`，與「高風險控制需要兩個 family」用同一份分類，查表不另寫清單）。

| # | 條件（由上往下第一個符合） | priority |
|---|---|---|
| 1 | `validation_status = refuted` | `null` |
| 2 | `validation_status = confirmed` 且 `review.incident_confirmed = true` | P0（正式） |
| 3 | `rule_id` 是 `vibesec.g2.hardcoded-secret` 或 `vibesec.g2.hardcoded-llm-key`（不論 `validation_status`） | P0（候選） |
| 4 | `kev = true` 且 `exposure ∈ {public, partner}` | P1 |
| 5 | `validation_status = confirmed` 且 `severity ∈ {critical, high}` | P1 |
| 6 | 授權類或發布信任類（`review_risk.risk_class`）且 `confirmed` | P1 |
| 7 | `validation_status = pending` 且 `severity ∈ {critical, high}` | P1（候選，1 工作日分流） |
| 8 | `validation_status = confirmed` 且 `severity = medium` | P2 |
| 9 | `validation_status = pending` 且 `severity = medium` | P2（候選） |
| 10 | `severity ∈ {low, info}`，或 `location.kind = architecture`（架構強化項） | P3 |
| 11 | 以上都不成立（例如 `severity: null` 的一般規則） | `null`（不猜測：不預設 P3，也不預設 P1） |

- **`refuted` 放第一列**：已反駁的發現不論其他欄位都是 `null`（以前放在最後一列，被駁回的祕密會先命中 P0，#517）。
- **第 2 列（已確認入侵跡象）**：人工裁決在 `rulings/<finding_id>.yaml` 設 `decision: confirm` 與 `incident_confirmed: true`（`refute`／`defer` 不允許設為 `true`），經 `ruling.py apply` 或 `g4_review.py` → `build_reports.py` 寫入發現的 `review.incident_confirmed: true`，查表直接升為**正式 P0**（0 天 SLA，只升不降；省略或 `false` 照常往下查表，#473）。
- **第 3 列只限兩條祕密規則（#544）**：gitleaks 不主動驗證金鑰（避免外傳，規則 7），未驗證前 `secret_live` 為 `null`（未知，不是 `false`），往嚴的方向先列為 P0（候選）並附 `SECRET_NOTE`；人工裁決在 `rulings/<finding_id>.yaml` 設 `decision: confirm` 與 `secret_live: true` 時升為**正式 P0**（E3），設 `secret_live: false`（已撤銷／無效）時**不列為 P0**、往下依 `severity`／`risk_class` 查表。`.env` 的兩條規則（`vibesec.g2.env-committed`、`vibesec.g2.env-not-ignored`）不套用第 3 列，照一般查表。
- **授權類、發布信任類**：範圍以 `review_risk` 的分類為準（授權類＝ASVS V8 的控制與 agent 工具過度授權；發布信任類＝幻覺套件、冷卻期違規、postinstall 外連等，見該檔的 `RELEASE_TRUST_RULES`）。改變範圍等於改變需要兩個 family 審查的範圍（AGENTS.md 規則 6），須維護者另外決定。
- **架構類靠順序避免壓成 P3**：`confirmed`、high 的架構類發現在第 5 列就是 P1，只有前面都不成立時才落到第 10 列。
- **`exposure`**：沒有威脅模型、沒有 `system.exposure` 或值不合法 → 視為 `public`。只有第 4 列用到它，所以只在 `kev = true` 的發現的 `notes` 寫明。

**KEV 的處理**（#517）：KEV 只在 `exposure ∈ {public, partner}` 時（第 4 列，不分驗證狀態）提升優先序；`internal` 曝險下 KEV 不另外加權，依驗證狀態與 `severity` 落到第 5–11 列。以前 pending 那一列是「`pending` 且 `severity ∈ {critical, high}` **或** `kev = true`」，沒有括號，照字面讀會讓 internal、KEV、medium 的發現 confirmed 時得 P2、pending 時反而得 P1。現在第 7 列不含 KEV，**同一組輸入下 `pending` 不會比 `confirmed` 得到更高的優先序**：第 4 列兩者相同；critical／high 兩者都是 P1（pending 標候選）；medium 都是 P2；授權類與發布信任類只在 confirmed 時直接得 P1。

查表不含 `evidence_grade`：E1 的 critical 仍是 P1 候選（進快速分流），這就是「低可信度不自動降級」的落實。

**`due_date`** ＝ `first_seen_at`（若無則取 `created_at`）的 UTC 日期 ＋ `vibesec.yaml` `scoring.priority_sla_days[priority]`；`priority` 是 `null` 時 `due_date` 也是 `null`。跨 commit 執行時，`scripts/build_reports.py --previous-findings <前次 findings.json>` 依穩定指紋 **`fingerprint`**（`fp:<16 hex>`，#540）繼承 `first_seen_at`，使同一發現的 SLA 不會每次重算。`fingerprint` 對程式／設定類以規則 ID＋正規化路徑＋正規化內容視窗計算（行號移動且內容不變 → 指紋相同；內容改變 → 指紋不同；檔案讀不到時退回行號雜湊並於 `notes` 註記），非程式類以穩定識別子計算，均不含 `commit` 與日期；既有 `id`（`VS-YYYYMMDD-<8 hex>`）保留作為單次出現的稽核 ID。候選和已確認用同一個公式；分流 SLA（「1 工作日內分流」）只寫在文件，不寫進欄位、不計算工作日。`created_at` 取 gate JSON 的 `finished_at`，同一組輸入的輸出逐位元組相同。`priority_sla_days` 讀不到或不合法（P0–P3 都要是非負整數、不得有其他鍵）→ 不套用預設值：所有發現的 `priority`、`due_date` 都是 `null`，`notes` 與 summary.md 第 4 節寫明原因（AGENTS.md 規則 2）。

**`notes` 的固定字樣**（`scripts/priority.py` 的常數；以「；」接在既有 `notes` 之後）：

| 情況 | 字樣 |
|---|---|
| 候選（`pending` 且 `priority` 不是 `null`） | `priority 為候選優先序（validation_status: pending），確認或駁回後改成正式的優先序或 null` |
| 第 2 列（已確認入侵） | `人工裁決已確認入侵／外洩跡象（incident_confirmed），直接升為正式 P0（#473）` |
| 第 3 列（祕密：`secret_live` 未驗證） | `secret_live 未驗證，需人工確認是否為正式環境的有效高權限金鑰` |
| 第 3 列（祕密：`secret_live: true`） | `人工裁決已確認金鑰仍有效（secret_live: true），列為正式 P0（#544）` |
| 第 3 列（祕密：`secret_live: false`） | `人工裁決已確認金鑰無效或已撤銷（secret_live: false），不列為 P0（#544）` |
| `kev = true` 且 `exposure` 未宣告 | `exposure 未宣告，視為 public` |
| 第 11 列 | `priority：severity 未知，無法查表，填 null（不猜測，#347）` |
| `priority_sla_days` 讀不到 | `priority：<原因>，不套用預設值，priority 與 due_date 填 null（#347）` |

範例（`tests/test_priority.py` 逐列測試；未列的欄位為 `false`／不適用）：

| 輸入 | 命中的列 | priority |
|---|---|---|
| `refuted`、`hardcoded-secret`、`kev = true`、critical、public | 1 | `null` |
| `confirmed`、`incident_confirmed = true`、low、`exposure = internal` | 2 | P0（正式） |
| `pending`、`kev = true`、medium、`exposure = public` | 4 | P1 |
| `confirmed`、`kev = true`、medium、`exposure = internal` | 8 | P2 |
| `pending`、`kev = true`、medium、`exposure = internal` | 9 | P2（候選） |
| `pending`、high、`exposure = internal`、非 KEV | 7 | P1（候選） |
| `confirmed`、幻覺套件（發布信任類）、low | 6 | P1 |
| `pending`、幻覺套件（發布信任類）、low | 10 | P3（候選） |
| `confirmed`、架構類、high | 5 | P1 |
| `pending`、一般規則、`severity: null` | 11 | `null` |

## 6. Finding JSON 逐欄說明

對照 `schemas/finding.schema.json`（`additionalProperties: false`，所有 `required` 欄位必須出現，不適用填 `null`）：

```json
{
  "id": "VS-20261003-9f3a1c2e",            // VS-<created_at 的 UTC 日期>-<sha256(rule_id ␀ path ␀ start_line ␀ commit)[:8]>；␀ = NUL，null 編成空字串；由 gate_result.py finding 產生
  "gate": "G5",                             // G0–G6
  "rule_id": "vibesec.g5.bola-cross-account", // vibesec 規則或 "<tool>:<原規則>"（gitleaks:、semgrep:、trivy:…）
  "title": "B 帳號可讀取 A 帳號訂單",
  "description": "GET /orders/{id} 未綁定 owner_id；以 B token 取得 A 的訂單 1001。",
  "control_id": "ASVS5-V8.2",               // 僅 catalogs 內存在者；查不到 null
  "cwe": "CWE-639",                         // 僅 catalogs 內存在者
  "cve": null,                              // 自寫程式無 CVE
  "severity": "high",
  "cvss_version": "4.0",
  "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
  "cvss_score": 7.1,                        // 由確定性計算器算出，不手填
  "epss": null, "epss_date": null,          // 無 CVE → 不適用
  "kev": null, "kev_date": null,
  "evidence_grade": "E3",                   // 雙帳號實測可重現
  "validation_status": "confirmed",
  "policy_tier": "blocking",                // 來自 blocking-policy.yaml
  "priority": "P1",
  "owner": "team-orders",
  "due_date": "2026-10-10",                 // created_at + 7
  "location": { "kind": "http", "path": "/orders/{id}", "start_line": null, "end_line": null,
                "package": null, "version": null, "url": "https://staging.example/orders/1001",
                "commit": "a1b2c3d" },
  "evidence_refs": [
    { "kind": "http_exchange", "ref": "reports/raw/G5/api-probes/bola-1001.json（示意；CI 目前只產 SARIF 與 gate JSON）",
      "digest": "sha256:…", "note": "expected 403, got 200 with A's order body" },
    { "kind": "model_review", "ref": "reports/raw/G4/review/round1-identity-authz-<provider>.json",
      "digest": null, "note": "2 families confirm; cites app/routers/orders.py:42" }
  ],
  "review": {
    "opinions": [
      { "role": "identity-authz", "provider": "anthropic-cloud", "family": "anthropic",
        "model": "claude-sonnet-5-5", "prompt_version": "identity-authz@2026-10-03.1",
        "round": 1, "verdict": "confirm", "rationale": "orders.py:42 無 owner 過濾…", "minority": false },
      { "role": "identity-authz", "provider": "openai-cloud", "family": "openai",
        "model": "gpt-5", "prompt_version": "identity-authz@2026-10-03.1",
        "round": 1, "verdict": "confirm", "rationale": "…", "minority": false }
    ],
    "requires_human": false,
    "human_decision": "2026-10-03 appsec-lead: confirmed via manual replay"
  },
  "retest_result": "not_retested",
  "sources": { "tool": "api-probes", "tool_version": "0.3.0", "rule_version": "2026-09",
               "advisory_url": null, "advisory_published": null, "queried_at": "2026-10-03T06:12:00Z" },
  "created_at": "2026-10-03T06:12:31Z",
  "notes": "前提：A、B 為同租戶一般使用者。"
}
```

套件類範例差異：`location.kind: dependency`，`package` / `version` 必填，`cve` 必填，`epss` / `kev` 查詢後填值（例 `"epss": 0.0312, "epss_date": "2026-10-03", "kev": false, "kev_date": "2026-10-03"`），`sources.advisory_url` 指 NVD / GHSA 官方頁。

祕密類範例差異：`title` 與 `description` 只保留遮罩（`sk-ab…9f3Q`）與 HMAC-SHA256 指紋（`[masked hmac-sha256:<12 hex>]`）；`evidence_refs[].ref` 指向 gitleaks 原生輸出，原始值不得進任何報告。

已接受風險（blocking-policy 例外）範例差異：`policy_tier` 為 `advisory`（閘門已降級，harness 不得升回），另帶選填欄位 `exception`，固定五欄：`{"path_glob": "examples/vulnapp/**", "reason": "…", "approved_by": "…", "expires": "2027-03-31", "agent_id": null}`（`agent_id` 只有 G0 的例外會寫）。沒有命中例外的發現省略此欄。各閘門的 `status_reason` 另以相同文字註明「N 筆命中 blocking-policy 例外」與「忽略的例外：…」（只列該閘門的規則；分不出閘門者每個閘門都列）。

例外不放行本次變更引入的發現（#163）：

- **diff 範圍的 G1、G2**（PR、`--staged`、`--base`、`--changed-files`）：只掃本次變更，每筆發現都是本次引入的，路徑型例外不套用，發現維持原本的 tier；`status_reason` 註明「N 筆發現位於例外涵蓋的路徑，但由本次變更引入，例外不套用（diff 範圍）」並列出規則與路徑。full 範圍（nightly、只給 `--target` 的全量掃描）照常套用。
- **G0**：例外綁定的 agent 條目，要與政策所在樹同一路徑威脅模型的同一條目完全相同才套用。CI 的受信任版 validate 比對 `_trusted/`（default branch）的版本；本機 harness 的政策樹就是受驗樹，所以一定相同。條目不同、該樹沒有這個 agent，或讀不到該樹的威脅模型 → 不套用，`status_reason` 註明「例外未套用：…：原因」。
- 掃描範圍由判定程式依自己的參數決定（`Policy.for_project(受驗樹, scope=…)`），PR CI 的判定程式取自受信任樹；`scripts/ci_invariants.py` 的 `pr_scope_wiring` 擋下 `pr-gates.yml` 以 full 範圍判定 G1、G2。
- 報告彙整（`scripts/build_reports.py`）沿用各閘門 JSON 的 `scope`（#532），所以 `findings.json` 的 `policy_tier`、`exception` 與閘門一致；`scope` 缺漏或不合法當成 `diff`（fail closed），分不出閘門的 `trivy:` 要所屬閘門與 G1、G2 都是 full 才套用例外。

## 7. SARIF 2.1.0 對映

`reports/vibesec.sarif` 由報告彙整（`scripts/build_reports.py`，#318）產生：把各工具 SARIF 的 `runs[]` 原樣串接，依閘門與工具名稱排序，每個 run 的 `properties.vibesec_gate` 記下閘門；所有 run 都移除 `snippet` 與 `contextRegion`（`artifactLocation` 與行列保留），因為非祕密規則框到的片段也可能碰巧含金鑰；祕密類 result 內所有 `message` 改成「`<ruleId>`（原文已移除，AGENTS.md 規則 7）」，因為工具訊息也可能帶祕密原文。祕密類以結果為單位判斷（#536）：G2 的 run 的每一筆，以及其他 run 中、經 `scripts/sarif_gate.py` 的 `map_rule`（與 `findings.json` 同一套對應）對到 `vibesec.g2.*`、`gitleaks:*` 或 cwe-map 中 `gate: G2` 規則的那一筆，例如 G3 的 semgrep 發出的 `vibesec.g2.hardcoded-llm-key`（`semgrep ci` 1.179 未登入時，`region.snippet` 帶比對到的原文），以及規則 `properties.tags` 含寫死憑證類 CWE（CWE-798；只用 cwe-map 裡有的 ID）的那一筆。遮罩的函式在 `scripts/sarif_redact.py`（只用標準函式庫）。

原始的 semgrep SARIF 也要先遮罩才能上傳（#564）：`semgrep scan` 1.179 同樣在 `region.snippet` 帶原文（實測）。workflow 把 semgrep 的輸出寫在 `$RUNNER_TEMP`（工作區之外，上傳 `reports/` 的 artifact 拿不到），再以 `python3 -I scripts/sarif_redact.py --in <原始> --out reports/<名稱>.sarif` 改寫，code scanning 與 artifact 只收改寫後的版本。semgrep 容器沒有 cwe-map 可用（沒有 PyYAML），所以這裡的祕密類只看規則 ID（`vibesec.g2.*`、`gitleaks:*`，或含 `.vibesec.g2.`：semgrep 把設定檔路徑接在規則 ID 前面）與上述 CWE tags。改寫失敗 → 不產生 SARIF，該工具記 incomplete，不改傳原始檔。pr-gates 呼叫受信任樹的 `_trusted/scripts/sarif_redact.py`，nightly 呼叫 default branch 的 `scripts/sarif_redact.py`。`ci_invariants.semgrep_sarif_redaction` 對每個 workflow 檢查這個接線。工具 SARIF 無法通過 `scripts/sarif_gate.py` 的讀取檢查時不串接，該閘門記 incomplete。所以 `vibesec.sarif` 不含 vibesec 自有的欄位（tier、證據等級、驗證狀態等），這些只在 `findings.json`。

下表是「從 Finding 產生 SARIF」的對映規格（只匯出 `location.kind ∈ {code, dependency, config}` 的發現、每個工具一個 `run`）。報告彙整目前不用它，也沒有程式產生這些欄位。

| Finding 欄位 | SARIF 位置 |
|---|---|
| `rule_id` | `result.ruleId`；`run.tool.driver.rules[].id` |
| `title` | `rules[].shortDescription.text` |
| `description` | `result.message.text` |
| `severity` | `result.level`（critical/high → `error`，medium → `warning`，low/info → `note`）；原值放 `result.properties.vibesec/severity` |
| `cvss_score` | `rules[].properties.security-severity`（GitHub 用此排序） |
| `cwe` | `rules[].properties.tags: ["external/cwe/cwe-89"]`；`rules[].relationships[]` 指向 CWE taxonomy |
| `location.path / start_line / end_line` | `result.locations[0].physicalLocation.artifactLocation.uri` / `region.startLine` / `region.endLine` |
| `location.package / version` | `result.locations[0].logicalLocations[0].fullyQualifiedName`（`pkg:npm/axois@1.0.0` purl） |
| `id` | `result.fingerprints["vibesec/id"]`；`partialFingerprints["vibesec/stable"]` = sha256(rule_id+path)（規格；目前尚無程式產生這些欄位） |
| `evidence_grade`, `validation_status`, `policy_tier`, `priority`, `control_id`, `cve`, `epss`, `epss_date`, `kev`, `kev_date`, `cvss_vector`, `gate` | `result.properties.vibesec/<欄位名>` |
| `evidence_refs[]` | `result.relatedLocations[]`（code_excerpt）與 `result.attachments[]`（tool_output、http_exchange） |
| `sources.tool / tool_version` | `run.tool.driver.name / version` |
| `sources.rule_version` | `rules[].properties.vibesec/rule_version` |
| `review.opinions[]` | 不進 SARIF（只在 findings.json） |
| `location.commit` | `run.versionControlProvenance[0].revisionId` |

## 8. Risk Register

`reports/risk_register.json` 由報告彙整（`scripts/build_reports.py`，#318）產生，形狀照 `docs/templates/risk-register.example.json`：

- `entries` 收 `location.kind ∈ {architecture, prompt}` 的發現，順序與 `findings.json` 相同；每筆只放追蹤需要的欄位，`note` 只在發現有 `notes` 時才放。
- `summary` 照抄判定 JSON（`gate_verdict.py enforce --json-out`）：`blocking`、`advisory` 是各閘門計數的加總（計數為 `null` 的閘門不加，它一定列在 `incomplete_gates`）。沒有判定 JSON 時三個值都是 `null`，不從發現自行計算。
- `threat_model_open_threats` 取自威脅模型中 `status: open` 的威脅；沒有提供威脅模型時是 `null`（沒有資料），與空清單（沒有 open threat）不同。

```json
{
  "generated_at": "2026-10-03T12:05:00Z", "project": "example-project", "mode": "shadow", "risk_tier": "L2",
  "commit": "0abc123…",
  "summary": { "blocking": 2, "advisory": 3, "incomplete_gates": ["G6"] },
  "entries": [
    { "finding_id": "VS-20261003-9f8e7d6c", "gate": "G0", "control_id": "MAESTRO-L3",
      "title": "客服 Agent 具致命三要素，架構缺口待確認", "policy_tier": "advisory", "priority": null,
      "severity": null, "evidence_grade": "E1", "validation_status": "pending", "owner": null,
      "due_date": null, "retest_result": null,
      "note": "待 harness 補：description（攻擊情境、影響、缺失控制）" }
  ],
  "threat_model_open_threats": [ { "id": "T-03", "category": "MAESTRO-L3", "gate": "G4", "status": "open" } ]
}
```

架構風險沒有 CVSS：攻擊情境、影響與缺失控制記在發現的 `description`（程式決定不了，由 harness 補上，`notes` 標「待 harness 補」）。`priority` 仍走 §5 查表（授權／發布信任類 confirmed → P1）。

## 9. 控制覆蓋狀態與覆蓋率

每道閘門的 gate result `coverage[]` 對適用控制逐一標狀態：

| state | 意義 |
|---|---|
| `pass` | 已測且無發現 |
| `fail` | 已測且有對應這個控制、`policy_tier: blocking` 的發現（`validation_status != refuted`）；只有 advisory 發現時記 `pass`（#550：與 `scripts/sarif_gate.py`、`scripts/g1_screen.py` 的實作一致） |
| `pending` | **待併入**：結果要由後續步驟補上，尚未補上（GLOSSARY.md「待併入」）。例如 G1 的 `VS-G1-SBOM`、`ASVS5-V15.2` 由 `g1_sbom.py` 併入，G4 的 `VS-G4-LLM-REVIEW` 由 `g4_review.py` 依審查紀錄併入。到最終判定時仍是 `pending` → 視同 `untested`，閘門至少 `incomplete`（§9.1） |
| `untested` | 本次未測（工具缺席、逾時、缺 token、diff 範圍外） |
| `not_applicable` | 依設計不適用，**必附 `reason`**（schema 強制） |

```
coverage_ratio = (pass + fail) / (pass + fail + pending + untested)
```

分母排除 `not_applicable`；分子只算「已完成測試」，`pending`（待併入）不算。

**三種 pending 的分工**（#518）：

| 層級 | 欄位 | 意思 | 例子 |
|---|---|---|---|
| 控制 | `coverage[].state: pending` | 待併入：這個控制的結果由後續步驟提供；最終判定仍未補上 → 視同未實測 | 審查紀錄缺席或未獲信任時的 `VS-G4-LLM-REVIEW`；審查 family 不足時該控制（docs/09 §11，閘門 `incomplete`） |
| 閘門 | `status: pending` | 證據完整，但有待人工裁決的發現（§9.1 第 4 列） | `requires_human` 且尚無有效裁決的 G4 發現 |
| 發現 | `validation_status: pending` | 這件發現的結論待驗證（§2） | E1 待分流的工具告警；family 不足、交人工裁決的審查發現 |

「已測、結論待人工」由閘門 `status: pending` 或發現的 `validation_status: pending` 表達，**不用** coverage `pending`：coverage `pending` 到最終判定會被當成未實測，閘門變成 `incomplete`。`summary.md` 同時列出總體、各閘門與各領域（docs/09 §8 的 14 領域，由 `scripts/review_domains.py` 與 `scripts/build_reports.py` 實作，#351）的覆蓋率，避免大量低風險 pass 掩蓋關鍵授權 fail。

### 9.1 閘門判定規則（gate verdict）

閘門 `status` 一律由 `scripts/gate_verdict.py` 判定，全 repo 只有這一份（以本節與該程式的 selftest 真值表為準；用語見 `GLOSSARY.md`）。各閘門只提供：blocking 發現數、`coverage[]`、未完成原因（工具缺席、逾時、缺 token…）、待人工裁決的發現，以及「依設計不適用」的宣告。依序判定，先符合者為準：

| 順序 | 條件 | `status` |
|---|---|---|
| 1 | 閘門宣告不適用（必附理由；同時有 blocking 或未完成原因 → 程式錯誤） | `not_applicable` |
| 2 | blocking 發現數 > 0 | `fail`（未完成項目以「另有未完成項目：」寫進 `status_reason`，不會遺失） |
| 3 | 有未完成原因，或 `coverage` 有 `untested` | `incomplete` |
| 4 | 有待人工裁決的發現 | `pending` |
| 5 | 以上皆無 | `pass` |

- **`fail` 只代表有 blocking 發現**：只有 advisory 發現時為 `pass`，advisory 照實計入 `findings_count`，對應的控制維持 `pass`（控制 `fail` 也只代表有 blocking 發現，見 §9 的表）；是否阻擋只看政策 tier。
- **`incomplete` 優先於 `pending`**：證據不完整比「證據完整、待人判斷」更不確定。
- **子結果併入**（例如 G1 的 SBOM、KEV）：依 `fail > incomplete > pending > pass > not_applicable` 取較嚴者，只升不降。
- **最終判定**：消費閘門結果前，`coverage` 仍為 `pending`（待併入）的控制視同 `untested`，閘門至少為 `incomplete`。閘門自報的 `status` 不直接採信：`coverage` 有 `untested`、或 `tools` 有 `missing`／`error`／`timeout`，閘門至少為 `incomplete`（#491）；`status_reason` 寫了什麼不影響這項判定。必要控制缺席也視同 `untested`（#583）：G1 是由後續步驟併入的 `VS-G1-SBOM`、`ASVS5-V15.2`，G2、G3 是 `sarif_gate.py` 推導的控制（`gate_verdict.REQUIRED_CONTROLS`）。
- 閘門程式不輸出 `untested` 這個閘門狀態；舊資料中的 `untested` 視為 `incomplete`。
- **阻擋判定**（enforce）：shadow 或靶場只報告 → 0；政策 `incomplete_gate_is_blocking_in_enforce` 列出的閘門 `incomplete`、`pending` 或缺席，或 mode／政策讀不到 → 2（優先）；有 blocking（或狀態為 `fail`）→ 1。PR head 送來的 gate JSON 先以 schema 驗證，不合法或缺席 → `incomplete`。政策列出、卻沒有以 `--gate` 傳入的閘門也算缺席（#551）；只判定部分閘門的呼叫端（nightly 的 G3／G4 全量、staging 的 G5／G6）以 `--partial <理由>` 明示，這些閘門改列在附註。pr-gates 的判定不得帶 `--partial`（`ci_invariants.verdict_wiring`）。自報 `pass`／`not_applicable` 卻有 blocking 計數的閘門，最終判定為 `fail`（與依計數阻擋一致；`is_clean` 與黑箱健康同樣不當成乾淨）；`pending` 帶 blocking 是待裁決，維持 `pending`。例外：閘門因 artifact 完整性失敗而 `incomplete`（`status_reason` 帶 `gate_verdict.TAMPER_MARK`，#598）時不看政策清單，enforce 下一律 2。這種情況是同一個 run 裡剛好一份同名 artifact、digest 卻核對不過（digest 不符、上傳的 job 沒有傳出 digest、API 沒有列出 digest），只有執行 PR 程式的 job 搶先上傳同名 artifact 才會出現（`scripts/artifact_guard.py`）；重跑單一 job 留下的同名多份、artifact 缺席不帶標記，照政策清單處理。這項收緊由維護者在 #598 決定，`blocking-policy.yaml` 不變；shadow 的實際退出碼不變，假設判定照同一規則算。`--gate` 的閘門 ID 不分大小寫，不是 `G0`–`G6` 或重複 → 用法錯誤（exit 2）；`gate_verdict.py` 未預期的例外也是 exit 2（無法判定），不使用代表「有 blocking 發現」的 1（#583）。

## 10. 重測規則

- 修復驗證使用**新版本**（新 commit / digest），重跑原失敗案例與相關安全對照案例；`retest_result` 設 `fixed` / `still_present` / `regressed`。
- `fixed` 需同等級證據：E3 的發現要再次實測回 403 或重現失敗；不得只因程式被改動就標 fixed。
- `regressed`：先前 `fixed` 的發現在後續版本再度出現（以 `partialFingerprints["vibesec/stable"]` 比對；回歸比對尚未實作）→ 自動升回原 priority，`notes` 記回歸 commit。
- 重測前 `retest_result: not_retested`；`refuted` 的發現不重測（`null`）。
- 重測結果寫回同一 `id`，不另開新 finding；歷史保留在 `evidence_refs[]`。
