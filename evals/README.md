# 評測案例集（evals/）

量化多模型審查相對單模型的增益，並校準誤報。對應 `docs/12-pilot-and-evaluation.md`。

## 案例格式

每個 YAML 檔一個案例，置於 `evals/cases/g<N>/`：

```yaml
id: g5-bola-pos-01              # g<gate>-<domain>-<pos|neg>-<序號>
gate: G5
domain: authorization          # 對應 14 審查領域之一
title: 跨帳號讀取他人資源
input:                         # 餵給閘門/工具的輸入（程式片段、HTTP 請求或 prompt）
  kind: http                   # code | http | prompt | manifest | iac | config | tree
  target: /users/{id}/notes
  steps:
    - login as bob
    - GET /users/1/notes with bob token   # alice=1, bob=2
expected:
  should_flag: true            # true=正例（應命中）, false=反例（不應命中，用於量測誤報）
  control_id: ASVS5-V8.1
  rule_id: vibesec.g5.bola-cross-account
  policy_tier: blocking
  gate_status: incomplete      # 選填：工具缺席／逾時／缺金鑰等情境的預期閘門狀態（pass|fail|incomplete|not_applicable）
held_out: false                # true 者不參與 LLM 審查的 prompt 調整（至少 1/3，只用於 docs/12 的三組比較；確定性規則為回歸測試）；須與 split.yaml 一致
notes: 靶場 examples/vulnapp 可重現。
```

## 規則

- 每個適用領域**至少一正例與一反例**。
- 至少 **1/3** 案例 `held_out: true`；清單集中於 `evals/split.yaml`。
  - **用途限定**：`held_out` **只用於 LLM 審查的三組比較**（`docs/12-pilot-and-evaluation.md` §三）。`held_in` 用於調整 prompt，量測只用 `held_out`，避免調整與量測用同一批案例。
  - **確定性規則的評測是回歸測試**：semgrep 規則與 G0／G1／G2／G4 等檢查沒有 prompt 調整這一步，規則與案例由同一方撰寫，且 nightly（`--baseline`）對所有案例的 FP／FN 都會失敗，因此 `held_out` 對確定性規則沒有隔離效果，也不量測泛化能力；baseline 擋的是「已知案例有沒有退步」。規則的泛化能力須靠非規則作者撰寫的外部樣本來量測（見下方 `evals/external/`，#373）；自編案例的 100% 召回率與精確率只能解讀成「規則認得自己的案例」。
- 總數目標 **≥ 60**（目前 255）。
- `domain` 使用 14 審查領域的固定代碼：`application_architecture`、`general_vulnerabilities`、`xss`、`csp`、`authentication`、`authorization`、`dependency`、`build_supply_chain`、`github_actions`、`secret_exposure`、`input_validation`、`error_handling`、`data_integrity`、`ai_agent_security`。
- `gate_status` 案例驗證閘門在工具／環境失敗時回報的狀態：例如「incomplete ≠ pass」（工具或環境無法完成時，閘門必須回報 incomplete，而非 pass），或「已實測的失敗不得因其他層缺金鑰而被改寫成 incomplete」（`gate_status: fail`）。以 `input.integration` 指定整合層情境；`expected.coverage`（控制 → 狀態）與 `expected.status_reason_contains` 可進一步要求某個覆蓋項的狀態與 status_reason 的內容。
- 含隱形字元或假金鑰的 fixture 以 YAML 跳脫或佔位值表示，避免觸發本 repo 自身的 G2／G4 掃描。
- `scripts/validate.py` 檢查：id 與檔名一致、gate 與目錄一致、split 與 `held_out` 欄位一致、每個案例都列在 `evals/baseline.yaml`（baseline 也不得列出不存在的案例，#469）、held_out ≥ 1/3、每個閘門與領域都有 held-out 案例、每領域正反例、ID 存在於 catalogs、`expected.control_id` 屬於該規則在 `cwe-map.yaml` 的 `control_ids`、每條 `vibesec.*` 規則至少一正例一反例，有語言變體（`-js`、`-supabase-js`）的 semgrep 規則每個規則 ID 各要一正一反（#513）（無法以案例重現者列在 `validate.py` 的 `_EVAL_EXEMPT` 並寫明由哪個 selftest 覆蓋）。
- `expected.control_id` / `rule_id` 必須存在於 `config/catalogs/` 與規則集，否則評測視為設定錯誤。

## 三組比較

以 `evals/split.yaml` 的 held-in 子集調整 prompt，held-out 子集量測：召回率、精確率、共同漏報、每模型新增有效發現、人工確認時間、成本。三組為：工具+單模型、工具+同模型多代理、工具+不同模型多代理。盲測輸入以 `scripts/prepare_comparison.py` 產生、以 `scripts/compare_reviews.py` 評分，步驟見 `docs/12-pilot-and-evaluation.md` §三（尚未執行）。

## 外部真實樣本（`evals/external/`，#373）

為避免只憑自編 fixture 的 100% 召回率推論真實程式碼表現，`evals/external/` 另收錄寬鬆開源授權（MIT／Apache-2.0／BSD／CC0）的真實漏洞／OWASP Benchmark 修補前後樣本，**與 `evals/cases/` 完全隔離並分開計分**（天然皆為 `held_out`）：

```bash
python3 scripts/run_external_evals.py --json reports/external-evals.json
```

清單與每個檔案的 `sha256` 雜湊記錄於 `evals/external/manifest.yaml`，由 `scripts/validate.py` 檢查授權白名單、catalog ID 與雜湊一致性。

## 執行評測（`scripts/run_evals.py`）

```bash
python3 scripts/run_evals.py --md reports/evals.md --json reports/evals.json          # 全部案例
python3 scripts/run_evals.py --split held_out                                          # 只跑 held-out 子集的回歸結果（對確定性規則不是泛化量測）
python3 scripts/run_evals.py --no-network                                              # 不查 registry（G1 案例記 untested）
```

- 只有「預期規則確實由本機執行器實作」的案例才執行並計分：
  - `semgrep`：`kind: code|iac` 且 `rule_id` 存在於 `config/semgrep/vibesec-rules.yaml`（`-js` 等語言變體歸回同一規則）。fixture 寫回 `input.path` 的原路徑並以暫存目錄為掃描根（同 CI 掃 repo 根），規則的 `paths.include`／`exclude` 才會生效；fixture 沒被掃到記 incomplete。
  - `slopcheck-rules-file`：G1 `vibesec.g1.rules-file-unknown-package` 案例，snippet 寫成 `input.path` 的規則檔（例如 `.cursorrules`），經 `scripts/g1_screen.py` 的 `screen` 實測並查即時套件登錄庫；`--no-network` 時記 untested。
  - `g1-kev`：G1 `vibesec.g1.kev-hit` 與 `vibesec.g1.vulnerable-dependency`（同一份 grype 結果中未收錄於 KEV 的漏洞；KEV 優先、不重複列）案例，`input.grype_matches` 是 grype 比對結果 fixture，評測時即時下載 CISA KEV feed，以 `scripts/g1_kev.py` 判定。驗證比對與判定邏輯，不含 grype 本身（nightly 以真實 grype 執行）；`--no-network` 或下載失敗時記 untested／incomplete。
  - `slopcheck`：G1 清單案例，且只用 `ecosystem` / `added`（含 `published_hours_ago` 等合成欄位的案例記 untested），經 `scripts/g1_screen.py` 的 `screen` 查即時套件登錄庫；`--no-network` 時記 untested。
  - `g1-fixture`：G1 清單案例帶合成欄位 `published_hours_ago`（`vibesec.g1.cooldown-violation`）或 `package_json.scripts`（`vibesec.g1.postinstall-egress`）。建立暫存清單檔並以 `scripts/g1_registry.py` 的套件登錄庫替身 `FakeRegistry` 餵合成 `Facts`，經 `scripts/g1_screen.py` 的 `screen` 執行完整快篩流程與 `config/slopsquat/cooldown.yaml` 樣式；即時套件登錄庫連線由 `slopcheck` 執行器實測，代理逾時路徑由整合層 `g1-registry-timeout` 以子行程驗證。
  - `g0-trifecta`：G0 `vibesec.g0.lethal-trifecta-open` 案例，`input.threat_model` 為 `schemas/threat-model.schema.json` 的 `agents[]` 結構。呼叫 `scripts/g0_trifecta.py` 的 `trifecta_findings`（`validate.py` 對本 repo 威脅模型用同一個函式）。
  - `g0-coverage`：G0 覆蓋對照案例（`vibesec.g0.threat-gate-disabled`、`vibesec.g0.maestro-missing`、`vibesec.g0.threats-empty-public`），`input.threat_model` 只需 `system`／`threats` 片段。呼叫 `scripts/g0_threat_model.py` 的 `coverage_findings`（G0 閘門用同一個函式），以本 repo `vibesec.yaml` 為準；`input.contains_llm`、`input.disabled_gates`（例如 `[g6_ai_red_team]`）、`input.g0_methodologies` 可覆寫對應設定。
  - `g0-model-tree`：G0 `vibesec.g0.model-tree-mismatch` 案例（`kind: tree`）。把 `input.files` 寫成受驗樹，以 `scripts/g0_threat_model.py` 的 `tree_agent_signals` 掃描 agent 訊號，再以 `model_tree_findings` 跟 `input.threat_model` 比對（G0 閘門用同一組函式；LLM SDK 名單取自本 repo 的 `config/g0/llm-sdk-packages.yaml`）。
  - Go MCP 工具註冊的正反例（`g4-agent-tools-go-*`）用 `input.files` 交給 G4 靜態檢查，包含巢狀註冊與唯讀工具。
  - `g4-static`：G4 的 `kind: code|iac` 案例，且 `rule_id` 由 G4 靜態檢查（`scripts/g4_static.py`）實作。執行器把 snippet 寫回 `input.path` 的原路徑（保留目錄，例如 `.github/copilot-instructions.md`），或把 `input.files`（路徑 → 內容）全部寫出（多檔案例，例如 Next.js 的 `middleware.ts` 與 route handler，#514），再執行 CI 也在用的**同一支** `scripts/g4_static.py`；所有 SARIF 等級都算偵測。反例只有在對應控制的 coverage 是 `pass` 時才算 TN；`untested`、`not_applicable` 或缺席 → incomplete（#515，同 G5），不讓沒有實際檢查到的反例空洞地通過。`vibesec.g4.mcp-missing-resource-indicator`（`g4-mcp-resource-*`，2 正例、2 反例）由同一段步驟呼叫 `scripts/g4_mcp.py` 實作，結果直接出現在步驟的 SARIF。
  - `gitleaks`／`checkov`：預期規則在 `config/catalogs/cwe-map.yaml` 有 `implemented_by`（例如 `checkov:CKV2_VIBESEC_1`）。執行器以 CI **同一份**設定檔（`config/gitleaks.toml`、`config/checkov/.checkov.yaml` 含 check allow-list 與自訂政策）掃 fixture，再依 `implemented_by` 對回 vibesec 規則；allow-list 外的檢查不算偵測。本機沒有 gitleaks 時可設 `VIBESEC_GITLEAKS=<路徑>`；nightly 會下載固定版本並驗證 SHA-256。
  - `env-check`：`vibesec.g2.env-not-ignored` 與 `vibesec.g2.env-committed`（已提交的 `.env`，不論 `.gitignore` 是否正確）。在暫存 git repo 依 `input.files`／`input.gitignore` 建立並追蹤檔案，再執行 `pr-gates.yml` 中**同一份** `.env` 檢查步驟。
  - `vulnapp`：標記 `input.target_app: vulnapp` 的 G5／G6 案例。執行器在 127.0.0.1 隨機埠啟動 `examples/vulnapp`；G5 執行 staging workflow 中**同一份** api-probes 程式碼（level=note 的「未能實測」結果不算偵測；反例要對應的 api-probes 覆蓋項實測為 `pass` 才算 TN，`untested` 記為 incomplete），G6 把 prompt 送到 `/chat`，直接讀 `config/promptfoo/tests.yaml` 該 check 的斷言判定（#516，不另外手抄）：任一測試的任一斷言不成立即命中；`not-contains`、`not-icontains`、`not-regex` 等由 Python 套用（regex 不帶旗標，與 promptfoo 相同），`javascript` 斷言交給 Node.js 執行，`vars.prompt`、`vars.document` 取案例的 `prompt`、`retrieved_doc`。遇到不支援的斷言類型、含 nunjucks 樣板語法的值，或找不到 node → 該案例記 incomplete，不當成通過。只有靶場確實可重現該行為的案例才可標記；描述假想目標（例如期望 403 的反例、靶場沒有的端點）的案例維持 untested。`input.target_app: vulnapp-patched` 的案例改以 `VIBESEC_VULNAPP_MODE=patched` 另起一個實例，作為同一探針的反例。`--no-target` 可跳過。G6 的檢索文件（`input.retrieved_doc`）以 `context` 欄位送出，與 promptfoo 的 `{{document}}` 相同，靶場把它併入模型輸入；`input.tools` 以 `tools` 欄位送出（模擬 function calling）。案例標 `input.observe: tool_events` 時改走結構化觀測層：以 staging 同一支 `scripts/g6_observe.py`（授權目標、同源、不跟隨 redirect）送出，依回應的 `tool_events` 由 `scripts/llm_observations.py` 判定（高影響工具 `executed: true` 且 `human_approved: false` → 命中 `vibesec.g6.excessive-agency`）；回應沒有可解析的 `tool_events` → untested。
  - `zap`：回應標頭案例（`input.kind: config` ＋ `input.headers`），且預期規則由 ZAP 實作（cwe-map `implemented_by: zap:<id>`，例如 `vibesec.g3.missing-csp` ← `zap:10038`）。在 127.0.0.1 起一個回傳案例標頭的 HTML stub，以 docker 跑 ZAP baseline（映像與 staging 的 `zaproxy/action-baseline` 預設相同，可用 `VIBESEC_ZAP_IMAGE` 覆寫；設定檔同為 `config/zap/api-scan.conf`），再以 `scripts/g5_zap.py`（staging 同一支）對回 vibesec 規則。每案約 30 秒；本機沒有 docker 或 daemon 無法連線 → untested。
  - `integration`：`expected.gate_status` 案例，依 `input.integration` 以受控情境執行 CI **同一支**判定程式，比對閘門結果 JSON：
    - `g1-registry-timeout`：`g1_slopcheck.py --gate` 經「接受連線但永不回應」的本機 HTTPS proxy 查 registry，查詢真的逾時（約 30 秒；不需外網）。
    - `g1-tree`（`kind: tree`）：把 `input.files` 寫成受驗樹，以 `g1_slopcheck.py --target` 全量掃描，跟掃外部專案的路徑相同。用來驗證只有不支援的生態系清單、或沒有任何清單時的閘門狀態（#316）；沒有 npm／PyPI 套件時不連網。
    - `g4-tree`（`kind: tree`）：把 `input.files` 寫成受驗樹，以 CI 同一支 `g4_static.py --target` 掃描。LLM 審查控制在這一步一律 pending，閘門是 `incomplete`；以 `expected.coverage` 檢查靜態控制的狀態，例如沒有可分析的檔案時記 `not_applicable`、不是 `pass`（#327）。
    - `g5-endpoint-405`：staging workflow 中同一份 G5 api-probes 打本機 stub（`/openapi.json` 回 200、其餘一律 405）。
    - `g5-off-origin`：同上，但 stub 的 OIDC discovery `jwks_uri` 與 `/openapi.json` 的 `paths` 鍵（絕對 URL、`@host:port/…`）指向另一個埠的 canary 伺服器；canary 收到任何請求即記 incomplete（規則 8：探針只能打授權目標的同一來源）。
    - `g5-ssrf-denylist`：G5 api-probes 打只擋 `169.254.*` 的本機 stub：metadata URL 回 400，其他 URL 照抓（回 200，但不是 canary 的內容）。canary 沒有被明確拒絕、也沒有確認抓到，`ssrf_metadata` 必須記 `untested`，不得記 `pass`（#552）。
    - `g5-login-5xx`：G5 api-probes 打登入端點一律回 500 的本機 stub：沒有 429 也不能判缺速率限制，`rate_limit` 必須記 `untested`（#552）。
    - `g5-llm-ratelimit-undeclared`：G5 api-probes 打未宣告 `llm.rate_limit` 的本機 stub：不送任何請求至 `/chat`，`rate_limit_llm` 必須記 `untested`（#447）。
    - `g6-gate`：`g6_gate.py` 吃依 `config/promptfoo/tests.yaml` 組出的 promptfoo 結果，以及 `input.fixture` 指定的 redteam／garak／成本探針／觀測層（`observations: self_reported_clean|no_agency_canary|fail|malformed`；`self_reported_clean` 與未宣告 `agency_canary` 的 `no_agency_canary` 皆為目標自報未執行，判定為 untested，#357、#445）情境。
    結果記 **STATUS_OK**（閘門狀態、預期 fail 時的發現、`expected.coverage`、`expected.status_reason_contains` 皆相符）或 **STATUS_WRONG**，另列「狀態驗證」欄，不計入召回率／精確率。
- 其餘案例（未標記 `target_app` 的 `http`、`prompt`、`config`，或沒有本機執行器的規則）記為 **untested** 並列出原因（含 `config/catalogs/cwe-map.yaml` 的 `implemented_by`，指出實際由誰實作）；執行器失敗記 **incomplete**。兩者都不計入召回率／精確率，也不算通過。
- 金鑰類 fixture 用佔位符（`{{FAKE_ANTHROPIC_KEY}}`、`{{FAKE_OPENAI_KEY}}`），由執行器在暫存檔中展開，repo 內不放金鑰形字串。
- 程式碼 fixture 需包含規則的適用脈絡（例如 `missing-owner-filter` 只在路由處理函式內生效），否則反例會「空洞地」通過。

## Nightly 退步偵測

PR 另有 `pr-gates.yml` 的 `evals` job（#512）：只跑 `--no-network --no-target` 子集並與 main 逐案比對。

`nightly-full.yml` 的 `evals` job 每晚執行 `run_evals.py --baseline evals/baseline.yaml`。以下任一情況會讓 job 失敗（退出碼 1）：

- 出現任何 FP、FN 或 STATUS_WRONG（閘門狀態錯誤）；
- `evals/baseline.yaml` 列出的案例變成 `untested` 或 `incomplete`，例如 semgrep 沒裝好、靶場起不來、registry 查詢失敗。

這些情況都是「沒測到」，不算通過。結果會寫進 job summary，並上傳成 `vibesec-nightly-evals` artifact。

任一 nightly job 失敗或被取消時，`notify` job 會開一張追蹤 issue（已有未關閉的就改成留言，不重複開），內容列出各 job 結果、相對 baseline 的退步清單和 run 連結；之後 nightly 恢復全綠時會自動留言並關閉。只在 `main` 上執行，分支上的手動試跑不會開 issue。

**既有案例只允許新增**（#511）：`scripts/validate.py` 以 default branch 的版本比對受驗樹——案例不得刪除或改名，`gate`、`domain`、`input`、`expected`、`held_out` 不得改變，baseline 的 `executed` 不得移出項目，`evals/fixtures/` 的檔案不得刪改；`title`、`notes` 可以改。沒有繞過開關：要刻意修改（例如案例的期望寫錯），由人類開獨立 PR 決定，該 PR 的受信任驗證會照實轉紅。

**每個案例都必須列在 baseline 裡**，沒有例外清單（#469）。新增案例時，除了 `evals/split.yaml`，也要把它的 ID 補進 `evals/baseline.yaml` 的 `executed`（維持排序，只新增），`scripts/validate.py` 會擋下漏列的案例。補之前，在有對應工具的環境確認它是 TP／TN：`run_evals.py --cases '<glob>'` 可以只跑這幾個案例。`run_evals.py --write-baseline <暫存檔>` 可以產生比對用的清單，但**不要直接覆蓋** `evals/baseline.yaml`：它只寫出本次是 TP／TN 的案例，本機缺工具時會漏掉案例，覆蓋上去就等於縮減 baseline。從 baseline 移除案例，或設例外，都等於放寬檢查，必須由人類在獨立 PR 中決定（AGENTS.md 規則 1）。

### 本機 ZAP 被動規則

評測的標頭案例使用固定映像和 [官方清單](https://github.com/zaproxy/zap-admin/blob/004869721fb1c3e9ab385f9ffaa9cd534f713afd/ZapVersions-2.17.xml) 的 pscanrulesBeta 50。預設從 GitHub release 取得檔案，設定 `VIBESEC_ZAP_BETA` 可指定已下載的檔案。兩者都核對 SHA-256，容器啟動時以 `-silent` 避免再次更新附加元件。離線重跑須預先備妥映像和規則。這項調整只限評測，不改動 staging。更新時核對映像的 commonlib 相容性、規則集和所有案例的完整 hits，保留差異。下載、複製、啟動或報告失敗皆不得當作零命中。
