# 08 — Harness Agent：把整條管線包起來的執行者

> 本文件定義 harness agent 的職責、輸入、狀態機、閘門順序、模式語意、`incomplete ≠ pass` 規則、exit code 與報告產物。它同時是 `.claude/skills/vibesec-harness/SKILL.md`、`config/harness/harness-agent.md` 與未來 Python CLI `vibesec run` 的規格。多模型審查細節見 `docs/09-multi-model-review.md`；證據分級與評分見 `docs/10-evidence-scoring-and-findings.md`。

## 1. 目的

Vibe Coding 把「人類撰寫、同儕審查、測試」壓縮成只剩「測試」。harness agent 的工作不是「再多一個 AI 看一眼」，而是**確保 G0–G6 每一道閘門都被確定性地執行、結果被統一格式記錄、沒跑到的部分被誠實標為未完成**，然後才把需要判斷的部分交給多模型審查與人工裁決。

harness agent 做五件事，順序固定：

1. **執行閘門**：依 `vibesec.yaml` 的 `gates.*` 逐一呼叫工具，套用 timeout 與 diff 範圍。
2. **彙整發現**：把 SARIF / JSON 原生輸出正規化為 `schemas/finding.schema.json` 的 Finding。
3. **多模型審查**：對需要判斷的發現呼叫四個 reviewer 角色（`.claude/agents/vibesec-*.md`），依輪次規則記錄意見。
4. **證據分級與評分**：E0–E3、validation_status、CVSS v4.0 / EPSS / KEV 分欄、P0–P3。
5. **產出報告與 exit code**：§9 的四份報告，並依 `mode` 與 blocking 政策決定 0 / 1 / 2。

harness agent **不做**的事：不寫修補程式碼、不改任何設定讓檢查通過、不跳過閘門、不猜 ID、不把模型信心當證據（見 §11）。

## 2. 輸入

| 輸入 | 來源 | 缺席時的處置 |
|---|---|---|
| 主設定 | `vibesec.yaml`（`mode`、`risk_tier`、`project.*`、`gates.*`、`review.*`、`scoring.*`）；每個鍵都登記在 `schemas/vibesec.schema.json`，分成生效、鎖定值、待處理三類，未登記的鍵與被改動的鎖定值由 `validate.py` 報錯（#385、ADR 0006） | 無法啟動；整次執行 exit 2 並寫 `summary.md` 說明 |
| 阻擋政策 | `config/policy/blocking-policy.yaml`（固定路徑，見下表） | 無法啟動（政策缺席不等於全部 advisory） |
| Provider 設定 | `config/providers.yaml`（固定路徑） | 審查階段全部 `incomplete`；確定性閘門照跑 |
| 目錄 | `config/catalogs/`（固定路徑） | 所有 `control_id` / `cwe` 填 `null` 並在 `notes` 說明；審查結論不得引用 ID |
| 威脅模型 | `project.threat_model`（符合 `schemas/threat-model.schema.json`） | G0 `incomplete`，`status_reason: "threat model file missing"`；`risk_tier` 退回 `vibesec.yaml` 所寫值並在報告標註「未經 G0 核對」 |
| Git diff base | 參數 `--diff <base>`；CI 中為 `github.event.pull_request.base.sha` | diff 範圍的閘門（G1、G3）退為 `scope: full`，並在 gate result 記 `diff_base: null` |
| 被測專案路徑 | 參數 `--target <path>`（本機 git repo 根目錄）；未給為本 repo。目前 G1 套件預檢（`scripts/g1_slopcheck.py --target`）、G2 機密掃描（`scripts/g2_secrets.py --target`）、G3 SAST／IaC（`scripts/g3_sast.py --target`）、G4 存取控制（`scripts/g4_access.py --target`；外部專案的 LLM 審查紀錄只採信本 repo 的 `reviews/g4/external/<目標 HEAD>.yaml`）、G0 威脅模型（`scripts/g0_threat_model.py --target`；讀目標自己的模型或 `--threat-model`）支援 | 目標沒有威脅模型 → G0 `incomplete`（threat model missing），不得改用本 repo 的模型。設定、政策、清單取自本 repo；本 repo 的 `exceptions` 只核准給本 repo 路徑，對外部專案不套用；是否為本 repo 由 `Policy.is_this_repo` 判斷：目標等於本 repo，或等於環境變數 `VIBESEC_PROJECT_ROOT`（判定程式與受驗樹分開時的受驗樹，例如 CI 的 workspace；須為存在的目錄）才算本 repo |
| 靶場 URL | 環境變數 `VIBESEC_TARGET_URL`（固定名稱）；CI 中來自 repo Actions 變數 `vars.VIBESEC_TARGET_URL`，不接受手動觸發輸入 | G5、G6 `incomplete`，`status_reason: "VIBESEC_TARGET_URL not set"` |
| 目標允許清單 | `config/targets.yaml`，由 `scripts/target_guard.py check <url>` 比對（只收 http/https；拒絕帶帳密的 URL 與雲端 metadata；deny 優先；預設只允許本機靶場） | 目標不在清單或清單無法讀取 → 不送任何 G5／G6 請求，兩個閘門 `incomplete`，`status_reason` 寫明檢查結果 |
| 雙帳號 Token | `VIBESEC_TOKEN_A`、`VIBESEC_TOKEN_B`（固定名稱） | G5 的 `bola_idor` 控制 `untested`，G5 整體 `incomplete`（雙帳號測試是必要條件） |
| 模型金鑰 | `config/providers.yaml` 各 provider 的 `api_key_env` | 該 provider 不可用；若導致高風險控制不足兩個 family → 相關發現 `pending`、閘門 `incomplete` |
| 審查包指紋金鑰 | 環境變數 `VIBESEC_FINGERPRINT_KEY`（至少 32 bytes）；沒有就用 `~/.config/vibesec/fingerprint-key`（`scripts/review_packet.py` 第一次執行時自動建立，權限 0600，不放進 repo） | 讀不到也建不出來、太短，或金鑰檔權限比 0600 寬 → 不產生含程式碼的審查包，外部 provider 無法審查；高風險控制不足兩個 family → 相關發現 `pending`、閘門 `incomplete`（#230） |

**固定路徑**：下列位置寫死在程式裡，不能由 `vibesec.yaml` 改指別處（ADR 0006：可設定的路徑等於讓人把受信任的政策或名單指到別處）。以前 `vibesec.yaml` 的 `reports_dir`、`policy_file`、`providers_file`、`catalogs_dir`、`output.*`、G1 的 `popular_lists`／`blacklist`／`allowlist`、G2 的 `config`、G6 的三個設定檔鍵都沒有讀取者，#386 刪除。

| 用途 | 固定路徑 | 讀取者 |
|---|---|---|
| 阻擋政策 | `config/policy/blocking-policy.yaml` | `scripts/vibesec_policy.py` |
| Provider 設定 | `config/providers.yaml` | `scripts/vibesec_providers.py` |
| 目錄 | `config/catalogs/` | `scripts/validate.py`、`scripts/gate_result.py` |
| 報告 | `reports/`：`vibesec.sarif`、`findings.json`、`risk_register.json`、`summary.md` | `scripts/build_reports.py --out-dir` |
| G1 名單 | `config/slopsquat/popular-npm.txt`、`popular-pypi.txt`、`blacklist.yaml`、`allowlist.yaml` | `scripts/g1_screen.py` |
| G2 規則 | `config/gitleaks.toml` | `scripts/g2_secrets.py`、pr-gates／nightly 的 gitleaks 步驟 |
| G6 設定範本 | `config/promptfoo/tests.yaml`、`config/promptfoo/promptfooconfig.yaml`、`config/garak/vibesec.probes.yaml` | `scripts/g6_promptfoo_config.py`、`scripts/garak_config.py` |

**`enabled` 的語意**：CI 一律執行每道閘門，不讀 `enabled`。`enabled: false` 只有兩個效果：G0 的覆蓋對照把該閘門回報為覆蓋缺口，harness 不選這個閘門（跳過的閘門在 summary 標 `untested`）。`enabled` 不接上閘門腳本，因為那會多一個繞過閘門的管道（AGENTS.md 規則 1、ADR 0006）。

## 3. 狀態機

```mermaid
stateDiagram-v2
    [*] --> Init
    Init --> LoadConfig : 讀 vibesec.yaml / policy / providers / catalogs
    LoadConfig --> ResolveTier : 讀 threat model，核對 risk_tier
    ResolveTier --> SelectGates : 依 trigger (PR / staging / design) 與 tier 挑選 enabled 閘門
    SelectGates --> RunGate : 下一個閘門（G1→G2→G3→G4 / G5→G6 / G0）
    RunGate --> RunTools : 依 tools[] 順序執行，套 timeout_seconds
    RunTools --> ParseNative : 解析 SARIF / JSON 原生輸出
    RunTools --> MarkIncomplete : 工具缺席 / 逾時 / error / 缺 token / 目標不可達
    ParseNative --> Normalise : 轉成 Finding（schemas/finding.schema.json）
    Normalise --> ApplyPolicy : 套 blocking-policy.yaml + tier_overrides
    ApplyPolicy --> Review : 需判斷的發現送 reviewer 角色（docs/09）
    ApplyPolicy --> Score : 確定性發現直接評分
    Review --> Score : 收齊意見；不足 min families → pending
    Score --> GateResult : 寫 gate-result（status / coverage / findings_count）
    MarkIncomplete --> GateResult : status=incomplete + status_reason
    GateResult --> RunGate : 尚有閘門
    GateResult --> WriteReports : 所有閘門完成
    WriteReports --> ExitCode : sarif / findings.json / risk_register.json / summary.md
    ExitCode --> [*] : 0 / 1 / 2
```

| 狀態 | 做什麼 | 失敗時 |
|---|---|---|
| Init | 建立 `reports/`、記錄 commit、時間、執行者（Claude Code / Actions / CLI） | 無法建立目錄 → exit 2 |
| LoadConfig | 讀四個設定檔，驗證 YAML 與 schema | 任一主設定缺席或不合法 → exit 2，不跑任何閘門 |
| ResolveTier | 讀 `project.threat_model`，比對 `risk_tier`。tier 一律以 `vibesec.yaml` 的 `risk_tier` 為準（`Policy.risk_tier`；G0、G1 不再自己讀 yaml）；威脅模型宣告值或 docs/01 §4 決策樹推導值**高於** `vibesec.yaml` → `validate.py` 報錯（CI 擋下）、G0 `fail`；`vibesec.yaml` 較嚴 → 警告（#495） | 檔案缺席 → G0 `incomplete`，繼續；`vibesec.yaml` 沒有 `risk_tier` → 政策讀不到，各閘門 `incomplete`（沒有預設值，比照 `mode`，#495） |
| SelectGates | 依事件挑閘門：PR 事件 → G1–G4；staging 事件 → G5、G6；design 事件 → G0。風險分級不會跳過閘門：L1 的效果在 ApplyPolicy（`applies_only_to_gates`） | 無任何閘門 enabled → summary 標示並 exit 0（shadow）或 2（enforce） |
| RunTools | 每個工具一個子程序，`timeout_seconds` 為閘門總預算；逐一記錄 `name / version / state / exit_code / output_ref / duration_seconds` | 見 §7 |
| ParseNative | SARIF 2.1.0 取 `runs[].results[]` 與 `tool.driver.rules[]`；JSON（grype、trivy、gitleaks、zap、promptfoo、garak）各自的 adapter | 解析失敗 → 該工具 `state: error`，閘門 `incomplete` |
| Normalise | 以 `gate_result.py finding` 產生 `id`（`VS-<created_at 的 UTC 日期 YYYYMMDD>-<sha256(rule_id ␀ path ␀ start_line ␀ commit) 前 8 hex>`；`␀` 是 NUL，`null` 編成空字串）、`rule_id` 前綴、`location`、`evidence_refs`、`sources` | 欄位缺失以 `null` 補，不得省略 |
| ApplyPolicy | 查 `blocking:` / `advisory:` / `tier_overrides.<tier>` / `exceptions:` 決定 `policy_tier`；`tier_overrides.<tier>.applies_only_to_gates`（例如 L1 是 `[G1, G2]`；閘門照樣執行）以外閘門的規則有效 tier 為 advisory（發現保留、不阻擋；規則所屬閘門取自 `vibesec.g<N>.` 或工具前綴，分不出閘門者如 `trivy:` 不降級）；`exceptions` 的讀取與比對（欄位完整、未過期、`rule_id` 相等且 path 以嚴格 glob 符合：單一 `*`／`?`／`[...]` 不跨越 `/`，`**` 須為整段路徑元件以跨越零到多層目錄，大小寫敏感，#159；G0 另須 `agent_id` 相同，且 agent 條目與政策樹的版本相同；diff 範圍的 G1／G2 不套用，因為發現都是本次變更引入的（#163）；外部專案不套用）一律經 `Policy.for_project(受驗樹, scope=…)` 取得的 `ProjectPolicy.classify`，命中只把 blocking 降為 advisory、發現保留；實作見 `scripts/vibesec_policy.py` | 規則不在任何清單 → `default_tier`；政策檔不符合 `schemas/blocking-policy.schema.json`（鍵打錯、`blocking` 寫成字串清單、`promote_to_blocking` 寫成純量、缺必填鍵；載入時驗證，#583）、`risk_tier` 缺席（沒有預設值，以前預設 L2，#495）或不是 L1／L2／L3（例如打錯成 `l3`）、`incomplete_gate_is_blocking_in_enforce` 含不合法的閘門名稱（例如 `G7`、`g1`）→ 政策無法載入、拋出例外（fail closed），不得靜默取不到 override 或略過該閘門；G0–G6 各腳本在進入點以 `vibesec_policy.load_policy` 只建立一次 Policy，政策檔缺席、無法解析或不合法 → 該閘門記一筆未完成原因（`blocking-policy 無法讀取（…）`）、狀態 `incomplete`，不分類任何發現，不得退回預設 tier 照樣判定；阻擋判定（`gate_verdict.py enforce`）另讀受信任樹的政策檔，讀不到時 enforce 下一律阻擋；例外缺欄位、`rule_id`／`path_glob`／`agent_id` 不是字串、`path_glob` 無法解析（例如 `a**b`、未閉合 `[`）、日期無效或已過期 → 不套用並列入 ignored |
| Review | 僅對 G4 與 E1 / E2 且 policy_tier 為 blocking 或 P0 / P1 候選的發現送審 | provider 失敗 → 意見缺席，見 docs/09 §11 |
| Score | 依 docs/10：CVSS v4.0 向量（工具提供或 reviewer 提議、人工確認後才填）、EPSS / KEV 查詢、E 等級、P 優先序 | 富化欄位查詢失敗 → `epss: null`、`kev: null`，`notes` 記原因；這一層只是 finding 的富化欄位，不影響閘門狀態。G1 閘門的 KEV 控制（`g1_kev.py`）是另一層：feed 取不到或不新鮮 → G1 `incomplete`，見 docs/02（#546） |
| GateResult | 寫 `reports/gates/G<N>.json`（符合 `schemas/gate-result.schema.json`） | — |
| WriteReports | 合併寫出 §9 的四份報告 | — |
| ExitCode | 見 §8 | — |

## 4. 閘門順序與理由

PR 事件固定順序 **G1 → G2 → G3 → G4**；staging 事件 **G5 → G6**；design 事件 **G0** 單獨跑。

- **G1 必須最先跑**（`gates.g1_supply_chain.order: first`）：惡意套件的 `postinstall`（Node）或 `setup.py`（Python）會在**安裝瞬間**執行。Nx s1ngularity 與 Shai-Hulud 蠕蟲就是在 postinstall 呼叫本機 Claude / Gemini CLI 刮憑證。若先跑 G3 的 Semgrep 或先 `npm ci` 以便測試，等於先讓惡意程式跑過一遍再來掃它。因此 G1 的四層檢查（Registry 健康度、名稱相似度、安裝 Hook 靜態檢查、冷卻期）要在**任何會觸發安裝的步驟之前**完成；harness 在 G1 通過前不得執行 `npm install`、`pip install`、`uv sync`。
- **G2 第二**：全 Git 歷史祕密掃描不依賴安裝，且一旦命中要先撤銷憑證，越早知道越好。
- **G3 第三**：SAST / IaC 需要原始碼，不需安裝；污點分析較耗時。
- **G4 最後**：靜態存取控制檢查加 LLM 審查，排在 G3 之後執行；`g4_static.py`、`g4_access.py` 不讀 G3 的結果。
- **G5 → G6**：兩者都打靶場；G5 先確認目標可達、取得雙帳號 session。G6 不使用帳號 token（staging 在 G5 結束即刪除）。
- **G0** 在設計、重大變更與導入 agent 時由人主持（docs/01「觸發時機與性質」），不在 PR 管線的關鍵路徑上，但其產物（威脅模型）是 ResolveTier 的輸入。

harness **不得**因 `vibesec.yaml` 該閘門 `tools` 中第一個工具缺席就跳到下一個閘門：每個必要工具（G5／G6 取自 `vibesec.yaml` 的 `tools`，與 GLOSSARY.md「靶場驗收」同義；其餘閘門固定如下）都要跑，並在 gate JSON 的 `tools[]` 逐一記錄；**任一**必要工具缺席、逾時或失敗，閘門就是 `incomplete`（AGENTS.md 規則 2），不能用其他工具的結果補過去。各閘門：G1 是 `syft`、`grype`（`trivy` 例外：PR 的 trivy fs 只上傳 Code Scanning，不併入 G1 判定，也不記入 G1 gate 的 `tools[]`，docs/02）；G2 是 `gitleaks`；G3 是 `semgrep`、`checkov`、`trivy-config`；G4 沒有 `tools`，必要的是靜態檢查腳本與兩個不同 family 的審查 provider；G5 是 `zap-baseline`、`zap-api-scan`、`api-probes`；G6 是 `promptfoo`、`garak`（G5／G6 任一缺席、逾時或失敗，該掃描或該層記 `untested`，閘門 `incomplete`）。最終判定也不採信自報的 `pass`／`pending`：`tools[]` 有工具 `missing`／`error`／`timeout`，閘門至少是 `incomplete`（§8、#491）。

## 5. 模式：shadow 與 enforce

| | `mode: shadow` | `mode: enforce` |
|---|---|---|
| 目的 | 試點期只報告 | 驗收後正式阻擋 |
| blocking 發現 | 照常記錄為 `policy_tier: blocking`，但 exit 0 | exit 1 |
| blocking 閘門 `incomplete` | 記錄，exit 0 | 若該閘門列在 `incomplete_gate_is_blocking_in_enforce`（預設 G1、G2）→ exit 2 |
| 閘門因 artifact 完整性失敗而 `incomplete`（#598） | 記錄，exit 0（假設判定為 exit 2） | 不看 `incomplete_gate_is_blocking_in_enforce`，一律 exit 2 |
| G2／G3 腳本遇到未預期的例外，或工具 exit 0 但 SARIF 是空的、被截斷（#496） | 兩種模式相同：腳本執行前先刪掉 `--gate` 指定的舊檔；崩潰時寫出 `incomplete` 的閘門結果（原因寫出例外類型），腳本 exit 2，不 traceback（以前 exit 1 會被讀成 blocking，舊的 pass 也可能被當成這次的結論）；SARIF 毀損 → 該工具 `error`、閘門 `incomplete` | 同左 |
| 報告 | 完整產出，`summary.md` 標題註明 `[SHADOW]` | 完整產出 |
| SARIF 上傳 | 照常（workflow 一律上傳） | 照常 |

shadow 的意思是「不擋」，不是「少做」。shadow 與 enforce 執行**完全相同**的閘門、工具、審查與評分；差別只在最後的 exit code。試點期的召回率 / 精確率數據（`docs/12-pilot-and-evaluation.md`）必須來自 shadow 模式的完整輸出。

模式只能由 `vibesec.yaml` 的 `mode` 或 CLI `--mode` 參數決定；harness agent 不得自行改寫。閘門腳本沒有 mode 參數，閘門結果的 `mode` 一律記受信任設定的值；`--mode` 只交給阻擋判定（`gate_verdict.py enforce --mode`），由它決定是否升為 enforce（ADR 0002）。`mode` 沒有預設值：缺席或不是 `shadow`／`enforce` 時，G0、G1 照樣寫出 `incomplete` 的閘門結果（`mode` 記 `enforce`、本閘門的控制 `untested`、由後續步驟併入的控制維持 `pending`、不執行任何檢查、exit 2），不會默默當成 shadow（#190）。`--mode` 只能把 shadow 升為 enforce（例如在 staging 工作流強制），**不得**把 enforce 降為 shadow。

### 5.1 shadow → enforce 的切換與退回

決定見 #333。依 AGENTS.md 規則 1，改 `mode` 與改政策一樣，必須由人在獨立 PR 決定；agent 可以準備 PR、整理證據，但不得合併。本節的「維護者」指 `.github/CODEOWNERS` 的 code owner（目前只有一位），也就是核准切換、判定系統性失效與執行 bypass 的人。

**範圍**：只有一個全域開關（`vibesec.yaml` 的 `mode`），不做逐閘門切換；要分階段，就用 `blocking-policy.yaml` 控制 blocking 的範圍（ADR 0002）。CI 的 `mode` 取自受信任樹（main），實際受影響的是 pr-gates：staging-blackbox 只有外部目標才受 enforce 影響（打靶場時只報告），nightly 不讀 `mode`。

#### 切換條件與觀察期（全部滿足才可切）

1. **前置條件**：
   - `main` 的 ruleset 設好 required status checks（#315），而且保留 bypass（見下方「破窗」）。
   - #325「agent 可先做的部分」全部完成，包括在分支上實跑 enforce 路徑並留下紀錄。
   - #325「需要人決定」第 1 點（G3–G6 的 `incomplete` 是否擋）已定案並合進 main。
   - 假設判定（§8、#334）已經合進 main。
2. **觀察期的起算**：上述最後兩項都合進 main 之後才起算，之前的 PR 與 nightly 不回補。
3. **PR**：連續 10 個合併進 main 的 PR，每一個都要記錄，不只記會擋的。假設判定只要會擋，就要有處置。會擋的情況是 exit 1（blocking 發現或閘門 `fail`）或 exit 2（列在 `incomplete_gate_is_blocking_in_enforce` 的閘門未完成，或 mode／政策讀不到），比 #333 原句「blocking 發現或 blocking 閘門 incomplete」略寬，偏 fail-closed。處置方式：真問題已修正；誤報已開 issue，或已由人用獨立 PR 補上政策例外。最近 10 個 PR 中，正常 PR 被假設判定誤擋的次數必須是 0。不沿用 `docs/12-pilot-and-evaluation.md` 的驗收門檻，那是多模型審查的增益指標。
4. **nightly**：觀察期內至少 14 個 UTC 日，有 main 上由 `schedule` 觸發、已經結束的 `nightly-full.yml` run（`workflow_dispatch` 不算；某天沒有 run 就不算那一天，但不重新起算）。nightly 本身就是 fail-closed（閘門不乾淨或工具失敗 → job 變紅並開追蹤 issue），所以以 run 的結論計數，不需要假設判定。結論不是 `success` 的 run，要在追蹤 issue 寫明原因與處置，分成三類：真問題，附上修正的 PR；誤報，附上 issue 或由人用獨立 PR 補上的政策例外；工具或外部 API 失效，寫明原因與恢復時間，並特別標出，因為那是下方「系統性失效」的前兆。
5. **觀察期中的政策變更**：放寬（新增政策例外、移出 blocking、從 `incomplete_gate_is_blocking_in_enforce` 移除閘門）不重算；收緊（新增 blocking 規則、在 `incomplete_gate_is_blocking_in_enforce` 加入閘門）時，PR 與 nightly 都從該變更合併的時間點重新起算。
6. **處置紀錄**：寫在 #333 的一則留言裡，觀察期間持續更新，分兩張表：
   - PR 表：每個合併的 PR 一列，欄位是 PR、假設退出碼、原因、處置連結。
   - nightly 表：每個 UTC 日一列，欄位是日期、run、結論、處置連結。可以用下面的指令查：

   ```bash
   gh run list --workflow nightly-full.yml --branch main --event schedule --limit 30 \
     --json databaseId,createdAt,conclusion --jq '.[] | "\(.createdAt[:10]) \(.databaseId) \(.conclusion)"'
   ```

#### 切換程序

開一個專門的切換 PR：

- 只改 `vibesec.yaml` 的 `mode: shadow` → `mode: enforce` 一行，以及對應的文件。
- 內文附上切換條件的證據：`compare_ci.py` 的輸出、處置紀錄留言的連結，以及 PR 表與 nightly 表。
- 由 code owner 核准後合併。

#### 退回程序

1. **預設往前修**：單一誤報的處理方式是修工具，或由人用獨立 PR 補上政策例外，不退回 shadow。
2. **只有系統性失效才整體退回**：某道閘門的工具或外部 API 失效，導致所有 PR 都被擋，而且無法在 1 個工作天內修好。由維護者判定；1 個工作天從第一個被誤擋的 PR 的 VibeSec Summary job 結束時間起算。
3. **退回 PR**：只改 `mode: enforce` → `mode: shadow` 一行。因為 CI 的 `mode` 取自 main，這個 PR 本身也是用 enforce 判定。
4. **破窗（break-glass）**：如果退回 PR 也被同一個失效擋住，由維護者用 ruleset 的 bypass 合併。這是由人執行，符合規則 1。#315 的 ruleset 因此必須保留維護者（或管理員）的 bypass，不能設成完全無法繞過。
5. **事後稽核**：每次用 bypass 合併之後，都要開一則 issue 並加上 `break-glass` label，記錄：
   - 觸發原因
   - bypass 合併的 PR
   - 人工確認 diff 只改了 `mode` 一行
   - 恢復計畫

   「只改一行」靠人工檢查，不做自動不變式，因為自動檢查在死結時一樣會被擋住。`break-glass` 不是 triage 狀態，所以不收進 `docs/agents/triage-labels.md`。
6. **重新切回 enforce**：根本原因已經修好並在 main 上驗證過，加上之後連續 5 個 PR 的假設判定都沒有誤擋；仍然依「切換程序」開專門的切換 PR。

**已知風險**：Dependabot 的安全性更新不受 cooldown 限制，enforce 下可能被 `vibesec.g1.cooldown-violation` 擋住。這不算切換的前置條件；觀察期內如果發生，就記一筆處置，解法（政策例外或修改 cooldown 規則）由人用獨立 PR 決定。

## 6. Diff-aware 與 full

- PR 事件只有 Semgrep 與 G1 是 diff-aware：Semgrep 以 `--baseline-commit` 只報新增的發現，G1 處理 `git diff --name-only <base>...HEAD` 的清單並比對 lockfile 的新增 / 升版項目。G3 IaC（Checkov、Trivy config）與 G4 靜態檢查掃整棵樹。
- G2 在 PR 掃 `base..HEAD`（本 PR 新增的 commit），nightly 掃全歷史：祕密可能在舊 commit。
- 各閘門的實際範圍寫在各閘門文件的「觸發時機與性質」；以前 `vibesec.yaml` 的 `diff_aware` 沒有讀取者，#386 刪除。
- G5、G6 沒有 diff 概念，永遠對目標全量。
- 夜間工作流（`.github/workflows/nightly-full.yml`）跑 Semgrep 全量、G1 全量／attest、G2 全 Git 歷史、G3 IaC 全量（Checkov／Trivy config）、G4 靜態檢查全量與 evals；G3（Semgrep + IaC）與 G4 靜態的結果經 `gate_verdict.py` 以 enforce 的規則判定，有 blocking 發現 → job 轉紅並開追蹤 issue（nightly 不擋 PR，`mode` 不變；G4 的 LLM 審查不在 CI 執行，#582）。G3、G4 不在 `incomplete_gate_is_blocking_in_enforce`，閘門 incomplete 本身不轉紅；所以兩個 job 另以 `scripts/nightly_expected.py` 把未完成的原因和 `config/nightly/expected-incomplete.yaml` 比對（#597）：清單只列預期內的未完成（G4 的 LLM 審查 pending、semgrep 已知的工具剖析失敗檔案），清單外的原因（新的 untested／pending 控制、新的剖析失敗檔案、規則逾時、工具自報失敗）→ job 轉紅並開追蹤 issue；清單有而這次沒出現的項目印 notice 提醒刪掉。這份清單不是政策，不影響 PR 閘門的狀態與阻擋判定。G5／G6 由 `staging-blackbox.yml` 每週日跑；CodeQL 由 repo 的 Code scanning default setup 執行。
- gate result 必須記錄 `scope` 與 `diff_base`；PR 階段 `scope: diff` 的「pass」只代表「變更部分通過」，`summary.md` 要寫明。

## 7. Timeout 與 `incomplete ≠ pass`

每個閘門有 `timeout_seconds`，為該閘門所有工具的總預算。單一工具逾時 → 該工具 `state: timeout`，閘門 `incomplete`（AGENTS.md 規則 2）；其餘工具照常跑完並記錄，但不能補足逾時工具負責的控制。

`timeout_seconds` 是 **PR 與本機範圍**的上限（#389）：
- 本機與 harness：`g2_secrets.py`、`g3_sast.py`、`g4_access.py` 以它為工具的逾時。
- CI：`pr-gates.yml` 與 `staging-blackbox.yml` 的閘門 job 以 `timeout-minutes: ceil(timeout_seconds / 60)` 執行；一個 job 跑多個閘門時取總和（`blackbox` 是 G5＋G6 ＝ 60 分鐘）。`scripts/ci_invariants.py` 的 `job_timeouts` 檢查兩者一致，新增的 job 必須歸入閘門對應表或豁免清單。
- `nightly-full.yml` 是全量掃描，範圍不同：每個 job 都要設 `timeout-minutes`，值由 workflow 自己決定。
- job 逾時被取消 → 該閘門的 gate JSON 缺席或不完整 → `gate_verdict` 記 `incomplete`（缺席記 `missing`；G1 只上傳了快篩結果時，SBOM 與 KEV 的必要控制缺席，視同未實測）。summary job 是 `if: always()`，照樣執行。

**規則**：任何導致「本來要檢查的東西沒有被檢查」的情況，一律 `status: incomplete` 並填 `status_reason`。絕不產生 `pass`。`coverage[]` 內受影響的控制標 `untested`（結果要由後續步驟補上的才標 `pending`＝待併入，GLOSSARY.md；最終判定時仍待併入的視同 `untested`，docs/10 §9），不得標 `pass`。

| 情境 | 工具 `state` | 閘門 `status` | `status_reason` 範例 | 備註 |
|---|---|---|---|---|
| 工具二進位缺席（`which gitleaks` 失敗） | `missing` | `incomplete` | `gitleaks binary not found in PATH` | 任一必要工具缺席即算（§4、AGENTS.md 規則 2）；每個缺席的工具都要在 `tools[]` 記錄 |
| 工具逾時 | `timeout` | `incomplete` | `semgrep exceeded 900s on 1,240 files` | 記錄已完成的部分輸出，但不據此宣稱 pass |
| 外部 API 失敗（npm registry、OSV、EPSS、KEV） | `error` | G1 `incomplete` | `registry.npmjs.org returned 503 for 3/12 packages` | EPSS / KEV 失敗只影響欄位（填 `null`），不影響閘門狀態；Registry 健康度查不到則影響 G1 狀態 |
| 缺 Token（`VIBESEC_TOKEN_B` 未設） | `api-probes: error` | G5 `incomplete` | `雙帳號測試需兩個 token（has_a=True, has_b=False）；缺 token 的 BOLA/JWT 檢查記為 untested` | `bola_idor` 控制 `untested`；其他 G5 檢查可照跑但閘門整體仍 `incomplete` |
| 目標不可達（`VIBESEC_TARGET_URL` 連線逾時或 5xx） | `zap-baseline: error` | G5 / G6 `incomplete` | `GET https://staging.example/healthz timed out after 30s` | 不得把「目標沒回應」當成「沒有漏洞」 |
| 威脅模型缺席 | — | G0 `incomplete` | `docs/threat-model.yaml not found` | 其他閘門照跑；`risk_tier` 標「未核對」 |
| Provider 全部不可用 | — | G4 `incomplete`；其他閘門中需審查的發現 `validation_status: pending` | `no provider reachable; 0/2 families for high-risk controls` | 確定性發現不受影響 |
| 靶場啟動失敗（本地 `uvicorn` 起不來） | — | G5 / G6 `incomplete` | `target failed to start: port 8000 refused` | — |
| Catalogs 缺席 | — | 各閘門照跑，但所有 `control_id` / `cwe` 為 `null`；最終判定至少 `incomplete` | 在 `notes` 記 `config/catalogs missing` | coverage 無法對應控制，不得標 `pass`；標 `pending`（待併入）的控制在最終判定視同未實測，閘門因此至少 `incomplete`（#518：以前寫「不算 incomplete」，與最終判定矛盾） |

`not_applicable` 只用於**依設計本來就不適用**的情況，且必須有 `status_reason`：例如 `project.contains_llm: false` → G6 `not_applicable`，`status_reason: "project.contains_llm is false"`；專案不使用 GitHub → G1 的 GitHub Actions 控制 `not_applicable`，理由寫明實際 CI 平台。「沒跑」永遠不是 `not_applicable`。

## 8. Exit code

依 `schemas/gate-result.schema.json`：

| exit | 條件 | 說明 |
|---|---|---|
| `0` | `mode: shadow`；靶場只報告（staging 目標為 `examples/vulnapp`）；或 `mode: enforce` 且無 blocking 發現、無 blocking 閘門 incomplete | 通過、影子模式或只報告 |
| `1` | `mode: enforce` 且至少一個閘門有 blocking 發現（`policy_tier: blocking` 且 `validation_status != refuted`），或閘門狀態為 `fail` | 阻擋 PR / 部署 |
| `2` | `mode: enforce` 且 `incomplete_gate_is_blocking_in_enforce` 內的閘門 `incomplete`、`pending` 或缺席（沒有以 `--gate` 傳入也算，除非呼叫端以 `--partial` 明示只判定部分閘門，#551）；任一閘門因 artifact 完整性失敗而 `incomplete`（不看政策清單，#598，見 docs/10 §9.1）；或 mode／blocking-policy 無法載入 | 「不知道」也要擋。這是 incomplete ≠ pass 的 CI 落地 |

判定一律由 `scripts/gate_verdict.py enforce` 執行（docs/10 §9.1、`GLOSSARY.md`「阻擋判定」）：`pr-gates.yml` 的 summary、`staging-blackbox.yml` 的 verdict 步驟與 harness 本機都用同一份規則，**`2` 優先於 `1`**。CI 以受信任樹（`_trusted/`）的這支程式執行；PR head 只提供 gate JSON，先以受信任的 schema 驗證，缺席、無法解析或不符 schema → 該閘門 `incomplete`。消費前先做最終判定：仍待併入（`coverage` 為 `pending`）或必須併入卻缺席的控制（G1 的 `VS-G1-SBOM`、`ASVS5-V15.2`）視同 `untested`；不採信閘門自報的 `status`，`coverage` 有 `untested`、或 `tools` 有 `missing`／`error`／`timeout`（含 G4 的審查 provider）時，閘門至少為 `incomplete`（#491）。`--mode` 只能把 shadow 升為 enforce，不能降級。`summary.md` 必須同時列出 blocking 與 incomplete 兩者。

shadow 下（靶場只報告除外），同一份規則再算一次假設判定（`GLOSSARY.md`「假設判定」、#334）：summary 在判定行之後多印一行 `**假設為 enforce**：exit N — 原因`（exit 0 時為 `exit 0（沒有 blocking 發現；依政策只報告的閘門）`）。實際退出碼仍是 `0`。shadow → enforce 的觀察期以這一行計數（#333）；`scripts/compare_ci.py` 會讀出兩邊的這一行並比對。

判定行一律寫實際結果：只有實際退出碼不是 `0` 時才寫「**判定：阻擋**」。實際不擋（shadow 或靶場只報告）卻有設定錯誤時（shadow 下是 blocking-policy 讀不到；靶場只報告時也可能是 mode 讀不到或 `--mode` 不合法），判定行仍寫「**判定：不阻擋**」，但會在它前面另印一行 `⚠ 設定錯誤：<原因>`，讓「讀不到」不會看起來像正常通過（incomplete ≠ pass）；enforce 下原因已經寫在判定行裡，不另印（#336）。

staging 的失敗通知（`.github/scripts/staging-issue.js`）不自行判定：同一步驟以 `scripts/gate_verdict.py blackbox` 計算黑箱健康問題清單，寫入 job output `blackbox_problems`（JSON 字串陣列，空陣列＝健康），notify 照用。blackbox job 本身的結果（失敗或取消）由 `staging-issue.js` 另外檢查：workflow 沒有傳 `--job-result` 給 `gate_verdict.py blackbox`，所以這一項不在 `gate_verdict.py` 裡判定。靶場看靶場驗收：G5／G6 都要 `fail` 且有 blocking，且 `vibesec.yaml` 列出的工具都有執行；外部目標看是否乾淨（`pass` 或 `not_applicable`）。

## 9. 報告產物

全部寫入 `reports/`（固定路徑）：

| 檔案 | 內容 | 消費者 |
|---|---|---|
| `reports/vibesec.sarif` | SARIF 2.1.0：各工具 SARIF 的 `runs[]` 原樣串接，依閘門與工具名稱排序，每個 run 的 `properties.vibesec_gate` 記閘門；所有 run 都移除 `snippet` 與 `contextRegion`（路徑與行列保留），祕密類 result（G2 的 run 的每一筆，以及其他 run 中對到 `vibesec.g2.*`、`gitleaks:*` 或 cwe-map 中 `gate: G2` 規則的，#536；規則 tags 含寫死憑證類 CWE 的，#564）的 `message` 改成固定文字（`scripts/sarif_redact.py`）；不含 vibesec 自有欄位（見 docs/10 §7） | `vibesec-pr-summary` artifact、harness |
| `reports/findings.json` | `{ "findings": [Finding...] }`，全部發現，含 `review.opinions[]` | 人工分流、evals、儀表板 |
| `reports/risk_register.json` | `location.kind: architecture` 與 `prompt` 的發現，加上 G0 的 open threats | AppSec / 治理 |
| `reports/gates/G<N>.json` | 每道閘門一個 gate result | CI、coverage 計算 |
| `reports/summary.md` | 人看的摘要 | PR comment、Slack |
| `reports/raw/<gate>/<tool>.*` | 工具原生輸出；`evidence_refs[].ref` 指向這裡 | 稽核、重現 |

`findings.json`、`risk_register.json`、`vibesec.sarif`、`summary.md` 由報告彙整（`scripts/build_reports.py`，GLOSSARY.md「報告彙整」、#318）產生，不由 LLM 手寫：

- 輸入一律以明確參數指定（`--gate`、`--sarif`、`--g0-findings`、`--review-findings`、`--verdict`、`--threat-model`），不掃描目錄。參數指定的檔案缺席或無法解析，或 `vibesec.yaml` 啟用的閘門沒有任何輸入，該閘門記 incomplete，列在 `summary.md` 的 INCOMPLETE 節。
- 不做判定：`summary.md` 的閘門狀態、計數與 Exit code 照抄 `gate_verdict.py enforce --json-out`，`risk_register.json` 的 `summary` 也是。沒有判定 JSON 時這些欄位留空（`—`／`null`），不從發現自行計算。
- 可重現：同一組輸入，輸出逐位元組相同；發現的 `created_at` 取所屬閘門 gate JSON 的 `finished_at`，不用執行當下的時間。
- 發現 ID 相同（規則、路徑、行號、commit 都相同）的結果只輸出一筆。同一個檔案上同一條規則會有多筆的來源，在 `location.path` 加錨點區分：G0 是 `#agent:<id>`／`#threat:<id>`，G1 的相依套件是 `#pkg:<套件>@<版本>`（有漏洞識別碼時再接 `;vuln:<識別碼>`），並填 `location.package`／`version`、`cve`（只限 `config/catalogs/cve-references.yaml` 有的，其餘寫在 `notes`）、`kev`、`kev_date`（#576）。其餘仍然撞 ID 的（例如同一行兩筆同規則的 gitleaks 命中）會合併。
- 發現數和 gate JSON 的 `findings_count`（blocking＋advisory）不一致的閘門，在 INCOMPLETE 節寫明兩邊的筆數與被合併的發現 ID（#576）；被 refute 的審查發現不算。這只是報告的說明，不改變判定。
- 政策例外依各閘門 JSON 的 `scope` 判定（#532），與閘門自己的分類一致：工具 SARIF 用所屬閘門的 `scope`，缺漏或不合法當成 `diff`；分不出閘門的規則（`trivy:`）要所屬閘門與 G1、G2 都是 `full` 才套用。`--scope`（預設 `diff`）只是後備，用於沒有提供 gate JSON 的 G1／G2，不放寬閘門 JSON 寫明的範圍。
- 程式決定不了的欄位（架構類發現的 `description`）省略，並在 `notes` 標「待 harness 補」；harness 只補有這個標記的欄位，補完刪掉那段標記。
- 退出碼：四份都寫出就是 `0`（即使有閘門 incomplete）；參數不合法、受信任的政策／目錄／schema 讀不到、發現不符合 finding schema（寫檔前以受信任的 schema 驗證每一筆，四份都不寫出）、寫檔失敗是 `2`；不使用 `1`（`selftest` 子命令失敗除外，與其他腳本相同）。

### summary.md 固定版面

```markdown
# VibeSec Summary — <project.name> @ <commit 7 碼>  [SHADOW|ENFORCE]  tier <L1|L2|L3>

## 1. 閘門狀態矩陣
| Gate | Status | Scope | Tools (ran/missing/timeout/error) | Blocking | Advisory | Coverage |
| G1 | pass | diff | syft ✓ grype ✓ trivy ✓ | 0 | 3 | 6/6 |
| G2 | fail | full | gitleaks ✓ | 1 | 0 | 2/2 |
| G5 | incomplete | full | zap-baseline ✗(missing) api-probes ✗(error) | – | – | 0/10（示意） |

## 2. INCOMPLETE（未完成，不等於通過）
> ⚠ G5: 雙帳號測試需兩個 token（has_a=True, has_b=False）
> ⚠ G0: threat model file missing — risk_tier L2 未經核對

## 3. 致命三要素（G0）
agent `support-bot`: private_data ✓ / untrusted_content ✓ / external_comms ✓ → **三要素成立**，leg_cut: external_comms（以 mitigation `egress_allowlist` 切斷，附 `deny` 證據；已緩解）

## 4. 發現（依 priority 排序）
| ID | Gate | Rule | Priority | Tier | E | Status | Location |

## 5. 控制覆蓋率
已完成測試 / 適用控制 = 18 / 27 = 66.7%（pass 15、fail 3、pending 4、untested 5、not_applicable 2）

## 6. 需人工裁決（requires_human）
| ID | 分歧 | 少數方 | 裁決狀態 |
每列附 `python3 scripts/ruling.py request <id>` 的指令；裁決格式與規則見 docs/09 §12。

## 7. Exit code: 1 — enforce 且 G2 有 1 件 blocking
```

INCOMPLETE 區塊永遠出現；沒有 incomplete 時寫「無」。

CI 的閘門狀態摘要（`reports/gate-status.md`，由 `gate_verdict.py enforce --markdown-out` 寫出、併入 job summary）在 shadow 下於判定行之後多一行假設判定（§8、#334）；`compare_ci.py` 從 VibeSec Summary 的 log 讀這一行。

## 10. 三種執行情境

### (a) Claude Code — `/vibesec-harness` skill

`.claude/skills/vibesec-harness/SKILL.md` 驅動。agent 用 Bash 執行確定性工具，用 Agent tool 呼叫 `.claude/agents/vibesec-*.md` 四個 reviewer sub-agent（第一輪各自獨立呼叫、不共享上下文；交叉輪把其他角色的 rationale 當輸入再呼叫）。sub-agent 只有 `Read`／`Grep`／`Glob`、沒有 Bash，角色提示把審查包與受驗樹的文字界定為不可信資料（#498，`scripts/reviewer_prompts.py` 由 `validate.py` 檢查）。語法：

```
/vibesec-harness [--gate g1,g2] [--mode shadow|enforce] [--diff <base>] [--target <path>] [--target-url <url>]
```

適用：開發者本機、PR 前自檢、G4 的 LLM 審查、人工裁決前的整理。限制：sub-agent 都是同一個 family（anthropic），因此**在 Claude Code 內跑的審查只滿足一個 family**；高風險控制仍需透過 `config/providers.yaml` 的其他 family 補第二個意見，否則維持 `pending`。

### (b) GitHub Actions

六條工作流：`pr-gates.yml`（G1–G4；只由 `pull_request` 觸發，Semgrep 與 G1 diff-aware，其餘全樹。不提供 `workflow_dispatch`：手動觸發沒有 base，產生的 check 卻與 PR 的同名，見 #547）、`nightly-full.yml`（Semgrep 全量、G1、G2 歷史、G3 IaC 與 G3 全量判定、G4 靜態全量、evals；CodeQL 由 Code scanning default setup 執行）、`staging-blackbox.yml`（G5 + G6）、`review-record-trust.yml`（外部 G4 紀錄與本 PR 新增或修改的人工裁決不得自證，#362）、`g4-review-rerun.yml`（PR review `submitted`/`dismissed` 後以受信任樹重跑 G4 審查紀錄判定並更新 PR 留言，#363）、`pr-base-changed.yml`（PR 的目標分支改變時標示 pr-gates 結果作廢，#368）。G4 靜態檢查由受信任樹的 `scripts/g4_static.py` 執行（`python3 -I`，本機 `scripts/g4_access.py` 與 `run_evals.py` 執行同一支），`scripts/ci_invariants.py` 擋下改回 workflow 內 inline 的寫法。Actions 以確定性工具為主；唯一例外是 staging 的選用 promptfoo redteam 會用模型金鑰呼叫 LLM（評分／攻擊生成）。SARIF 上傳 Code Scanning、各 `reports/*-gate.json` 當 artifact 保留；`findings.json`、`risk_register.json`、`summary.md`、`vibesec.sarif` 由 `scripts/build_reports.py` 確定性產生（GLOSSARY.md「報告彙整」，§9）：PR 由 `pr-gates.yml` 的 summary job 在 `gate_verdict` 之後以 `python3 -I _trusted/scripts/build_reports.py` 產生（SARIF 只給各 gate JSON 列出的工具；G4 審查發現取自 `g4_review gate --findings-out`），併進 `vibesec-pr-summary` artifact，step summary 仍只顯示 `gate-status.md`；`scripts/ci_invariants.py` 擋下改呼叫工作區的腳本。harness 也先呼叫它，再補 `notes` 標記「待 harness 補」的欄位。LLM 審查由 (a) 或 (c) 讀取 artifact 後執行。Actions 自身也是被審對象：第三方 Action 必須固定完整 SHA、`permissions:` 最小化、`pull_request_target` 需追查完整路徑（docs/09 §9 原則 2）。

### (c) 未來 Python CLI（僅規格）

```
vibesec run --gate g1 --mode shadow --diff origin/main
vibesec run --gate g5,g6 --target-url $VIBESEC_TARGET_URL
vibesec review --findings reports/findings.json --roles appsec,identity-authz
vibesec report --format summary|sarif
```

CLI 讀同一份 `vibesec.yaml`，實作同一個狀態機，透過 `config/providers.yaml` 的統一 `complete()` 介面呼叫多家 provider。本 repo 的文件與 schema 即其驗收標準。

## 11. 禁止行為（摘自 AGENTS.md，harness 必須遵守）

1. 不得停用、跳過、放寬 `enabled: true` 的閘門；不得修改 `blocking-policy.yaml` 把 blocking 降為 advisory。
2. 工具缺席 / 逾時 / API 失敗 / 缺帳號 / 缺文件 / 環境無法啟動 → `incomplete`，絕不 `pass`。
3. CWE / CVE / ASVS / LLM Top 10 ID 只能查 `config/catalogs/`；查不到填 `null`。
4. CVSS、EPSS、KEV 分欄記錄；不做 `CVSS × EPSS × 信心` 乘法；模型信心不轉成 E 等級。
5. `evidence_grade` 與 `validation_status` 分開；兩者都不是嚴重度。
6. 高風險控制至少兩個 family；第一輪不交換；最多兩輪交叉；保留少數意見；不多數決；分歧 `requires_human: true`。
7. 資料不出境：見 §12。報告中的祕密只保留遮罩（至少遮住 8 個字元：16 字元以上留前 4 後 4，較短的少留或全遮）與 HMAC-SHA256 指紋（`[masked hmac-sha256:<12 hex>]`）。
8. G5 / G6 探針只打 `VIBESEC_TARGET_URL` 指向的授權環境；harness 必須在發送任何請求前以 `scripts/target_guard.py` 確認該 URL 在 `config/targets.yaml` 的授權允許清單內（預設拒絕；`denied_host_suffixes` 目前為空）。

## 12. 資料駐留規則

每個 provider 在 `config/providers.yaml` 宣告 `allowed_data_classes`（`public / internal / confidential / pii`）。規則 7 同樣約束**執行 `/vibesec-harness` 的主 agent（orchestrator）本身**（#542），不只約束 `review_provider.py`：

- **步驟 0 主 agent 守衛（`scripts/harness_data_guard.py`，#542）**：主 agent 在讀取受驗樹原始碼或工具原始輸出之前，先依目標威脅模型的 `assets[].sensitivity` 最高等級判定專案資料分級（無威脅模型一律視為 `confidential`），並以 `vibesec_providers.may_send` 檢查主 agent 所用 provider（預設 `anthropic-cloud`，可由 `VIBESEC_ORCHESTRATOR_PROVIDER` 指定地端／內網 provider）。若不允許，主 agent 必須**拒跑**（退出碼 2）、將狀態記為 `incomplete`，並指引改走純 CLI／CI 路徑（§10(b)/(c)）或改用地端 orchestrator。
- harness 送審前要替每個發現決定資料分級：

- 取 `location.path` 對應元件在威脅模型 `assets[].sensitivity` 的最高等級；無威脅模型時一律視為 `confidential`。
- 程式碼片段本身預設 `internal`；含祕密（即使已遮罩）、個資樣本、客戶資料 → `confidential` 或 `pii`。
- 例外：威脅模型把原始碼資產標為 `sensitivity: public`（公開 repo，例如本 repo 的 `a-source`）時，取自該 repo 的程式碼與文件片段為 `public`；但上一條的升級條件仍優先（含祕密、個資、客戶資料的片段照樣是 `confidential`／`pii`）。
- 只有 `allowed_data_classes` 包含該等級的 provider 才可收到該內容。雲端 provider（`anthropic-cloud`、`openai-cloud`、`anthropic-bedrock`、`gemini-cloud`、`glm-cloud`、`deepseek-cloud`）預設不收 `confidential` / `pii`；這類內容只送 `rotation.sensitive_data_providers` 列出的地端／內網 provider（`intranet-deepseek`、`intranet-glm`、`lmstudio-local`、`onprem_vllm`）。內網 provider 在 `providers.yaml` 預設停用，實際端點由不入版控的 config/providers.local.yaml 提供（docs/09 §1、#537）。
- 若沒有任何可用 provider 符合分級 → 該發現 `pending`、`notes` 記 `no provider allowed for data_class=pii`，閘門對該控制 `incomplete`。harness **不得**為了湊足兩個 family 而降級資料分類或改送不被允許的 provider。
- 中國廠區（CSL / DSL / PIPL）專案：`providers.yaml` 只啟用地端 provider，並且報告只傳去識別化統計（見 `docs/13-roadmap-governance-compliance.md`）。
