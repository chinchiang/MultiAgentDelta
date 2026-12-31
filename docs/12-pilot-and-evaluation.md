# 12. 試點與評測

本框架在全面導入前，先以**影子運行（shadow）**試點，量化多模型審查相對單模型的增益，並校準誤報。

## 一、試點設計

- **期程**：4 週。
- **範圍**：3 種代表性專案（例如 Web + API、純後端腳本、含 LLM/Agent 應用）。
- **啟動方式**：人工提交固定版本（commit / digest）啟動，`mode: shadow`，**不自動阻擋合併或部署**。
- **GitHub Actions**：納入測試內容；未使用 GitHub 的專案記為 `not_applicable` 並檢查實際 CI 平台。
- **資料隔離**：未分類資料留地端 provider；測試在隔離環境執行；無未核准外傳或越權操作。

## 二、評測案例集（`evals/`）

- 至少 **60 個**漏洞／控制測試案例，涵蓋 14 個審查領域與六道閘門；每個適用領域**至少一正例與一反例**（反例用於量測誤報）。
- 至少 **1/3** 標記為 `held_out: true`（清單與分布記錄於 `evals/split.yaml`）。`held_out` **只用於下方 §三的 LLM 審查三組比較**：`held_in` 用於調整提示（prompt），量測只用 `held_out`，避免調整與量測用同一批案例。
- **確定性規則的評測是回歸測試**：semgrep 規則與 G0–G6 的靜態／探針檢查沒有 prompt 調整，規則與案例由同一方撰寫，且 nightly（`--baseline`）對所有案例的 FP／FN 都會失敗；因此 `held_out` 對確定性規則沒有隔離效果、也不量測泛化能力，自編案例的 100% 召回率與精確率只能解讀為「規則認得自己的案例」（baseline 擋的是「已知案例有沒有退步」）。規則的泛化能力另由非規則作者撰寫的外部真實樣本量測（見下方 `evals/external/`，#373）。
- 案例格式見 `evals/README.md`。案例置於 `evals/cases/g0..g6/`，目前數量以 `evals/README.md` 為準（`validate.py` 核對）；試點期持續補齊尚無案例的規則。
- 外部真實樣本另獨立置於 `evals/external/`（寬鬆開源授權之真實漏洞／OWASP Benchmark 修補前後配對，由 `scripts/run_external_evals.py` 獨立計分並附 Wilson 95% 區間，不與自編案例混算；`validate.py` 核對授權白名單與檔案 `sha256`，#373）。

## 三、三組比較

固定案例、資料與預算上限，比較：

1. **工具 + 單模型**
2. **工具 + 同模型多代理**（同一 family 多角色）
3. **工具 + 不同模型多代理**（≥2 不同 family，本框架預設）

量測：召回率、精確率、共同漏報（common false negatives）、每個模型的新增有效發現、人工確認時間、成本。

> **狀態：尚未執行。** 下列工具只準備盲測輸入與評分；截至目前沒有任何真實模型的三組結果，本專案不宣稱多模型優於單模型。工具的 selftest 用的是合成資料，不是實驗結果。

### 執行步驟

```bash
# 0. 看案例數（不需要指紋金鑰、不寫任何檔案）：held-out 總數、可盲測（正例／反例）、排除數與原因
python3 scripts/prepare_comparison.py count

# 1. 準備（不呼叫模型）：盲測審查包、三組計畫、執行腳本與答案檔
python3 scripts/prepare_comparison.py prepare --out reports/comparison/run-01
#    預設：--split held_out --data-class internal
#          A=anthropic-bedrock:auto  B=anthropic-bedrock:auto,anthropic-cloud:auto  C=anthropic-bedrock:auto,gemini-cloud:auto
#    覆寫範例（全在內網，可用 confidential）：
#    --data-class confidential --arm A=intranet-glm --arm B=intranet-glm,intranet-glm:architecture --arm C=intranet-glm,intranet-deepseek

# 2. 執行（會花費 API 額度、需要金鑰與網路；由人決定何時跑）
reports/comparison/run-01/run.sh

# 3. 評分：需要 answer-key.json；分歧可另附人工裁決 {"<組>/<packet_id>": "flag"|"clear"}
python3 scripts/compare_reviews.py --dir reports/comparison/run-01 [--rulings rulings.json]
```

`prepare_comparison.py` 的設計：

- **只用 held-out（專用於 LLM 審查比較）**：`evals/split.yaml` 的 `held_in` 用於調整 prompt，量測只用 `held_out`，避免調整與量測用同一批案例（此切分只隔離 LLM 提示調整，不構成確定性規則的泛化量測）。另排除 `gate_status` 狀態驗證案例、需要執行中靶場的 `target_app` 案例（去標籤後 vulnapp 與 vulnapp-patched 的輸入相同，靜態審查無從區分），以及去標籤後仍含案例 ID／rule_id、或輸入相同但答案不同的案例。可盲測與排除的確切數字會隨案例增減而變動，文件不寫死，以 `python3 scripts/prepare_comparison.py count` 的輸出為準（`prepare` 用的是同一份判斷，#370）。
- **盲測**：審查包只含案例 `input`（遞迴去除 `title`、`notes`、`expected`、`target_app` 等欄位），`packet_id` 以 HMAC-SHA256（salt、案例 ID）產生，同一 salt 可重現；salt 與對照只寫在 `answer-key.json`，不得送給模型。審查包宣告 `data_class`，`review_provider.py` 取審查包與 `--data-class` 中較嚴格者。
- **計畫驗證**（規則 6、7）：provider 須 `enabled`、`allowed_data_classes` 含審查包分級，confidential／pii 只能用 `sensitive_data_providers`；A 恰 1 個 agent，B ≥2 個 agent 且只有 1 個 family，C ≥2 個 agent 且 ≥2 個 family。不符就不產生任何檔案。
- **角色**：`auto` 依案例 domain 取 docs/09 §8 的主責角色，三組同一規則；角色本身會透露領域，但每個領域都有正反例，不透露答案。預設 B 與 C 都是「同一角色、兩個獨立 agent」，兩組只差在 family，呼叫數相同（預算一致）；A1、B1、C1 是同一 provider:role 的獨立呼叫。

`compare_reviews.py` 的設計：

- 每次 call 的 state 照實計數（ran／missing／timeout／error／refused）；輸出檔不存在 = missing，與計畫的 provider／role／data_class 不符 = error。任一 agent 沒有 ran → 該組該案例 `incomplete`，**不算對、也不算 clear**。
- `confirm` = flag、`refute` = clear、`uncertain` = 未判定。多代理組只有全部一致才有結論；分歧保留全部意見與少數意見、標 `requires_human`，**不多數決**，人工裁決後才有結論（來源標 `human`）。
- **裁決前與裁決後分開列（#577）**。人工裁決只會套用在分歧上：單模型組沒有分歧，錯誤永遠不會被修正；多代理組的分歧則由人修正。把兩者混在一起，第二個模型就算永遠回答 `confirm` 也能讓多代理組的召回率變成 1.00。所以每組列兩套數字：
  - `pre_ruling`（裁決前）：只算模型自己的結論。交人工的案例（分歧、`uncertain`）**留在分母**：正例交人工不算抓到，召回率 = TP ÷（TP＋FN＋交人工的正例），另列 `escalated_positives`／`escalated_negatives`。**三組之間只比這一套**：`vs_single` 列出各多代理組相對 A 組的召回率差、精確率差與 `better_than_single`（召回率較高而且精確率沒有變差）；任一組有 `incomplete` 的案例或分母不同就不比較。
  - `after_ruling`（裁決後）：含人工裁決，只以有結論的案例計算，並列出其中幾筆結論是人下的（`human_decisions`）。這一套**不能跨組比較**。
  - `human`：交人工的案例數 `requires_human`，以及其中已裁決（`ruled`）、未裁決（`unresolved`）各幾件。這是人工成本的件數；時間與費用由人另外記錄，不得補造。
- **新增有效發現**（`additional_valid_vs_single`）：A 組沒抓到的正例，該組由模型自己（一致，不靠人工裁決）得到 flag 結論，記給判 flag、而且不是 A 組原班（同一 provider／角色）的 agent——A 組原班再跑一次不是新的模型帶來的發現。判了 flag、但該組要靠人工裁決（或還沒裁決）才有結論的，另列 `flagged_but_needed_human`，不計入。
- 各組另列 TP／FP／FN／TN、精確率（附分母與 Wilson 95% 區間）、coverage、一致率、每個 agent 的個別結果、共同漏報。**不做綜合分數，不讀模型自評信心**（規則 4）。任一 call 不是 ran → `incomplete`；有未裁決分歧 → `pending_human`；兩者都不是 complete（離開碼 2）。
- 回歸測試 `tests/test_compare_reviews_fairness.py` 是一個模擬（不是實驗結果）：模型 X 準確率 60%，第二個「模型」永遠回答 `confirm`。有完整裁決或沒有裁決時，C 組裁決前的召回率與精確率都和 A 組相同，常數模型沒有新增有效發現。

注意事項：

- **成本**：預設每個審查包 × (1 + 2 + 2) = **5 次 call**（A 1 次、B 2 次、C 2 次），總數是 `count` 的可盲測數 × 5，`prepare` 也會印出實際的 call 數；`rotation.budget.max_calls_per_run`（400）以一次 harness 執行為單位，此實驗應另行核准預算。費用與人工確認時間不在模型輸出中，需人工另行記錄，不得補造。
- **來源標記**（#329、ADR 0004）：`prepare_comparison.py` 以指紋金鑰（`VIBESEC_FINGERPRINT_KEY` 或 `~/.config/vibesec/fingerprint-key`；拿不到就不產生任何檔案，不自動建立）對每份審查包封上 `kind: eval-fixture` 的來源標記。合成案例刻意不遮罩（G2 案例的假祕密正是要讓模型找的）。`review_provider.py` 只送出標記有效的審查包；**#329 之前準備的 run 沒有標記，要重新 prepare**。準備之後改過的審查包也會被拒送。
- **資料分級**：評測案例是本 repo 的合成 fixture，預設 `internal`；境外雲端 `glm-cloud`、`deepseek-cloud` 只收 public，放進 internal 計畫會被拒絕。改用 confidential／pii 時三組都只能用地端／內網 provider（intranet-glm、intranet-deepseek、lmstudio-local、onprem_vllm）；內網 provider 要先在 config/providers.local.yaml 提供端點並啟用（docs/09 §1）。
- **可比較性**：`anthropic-bedrock` 不接受 temperature，同一 prompt 的輸出可能不同；內網端點連不到會是 error。只有三組都 complete 且分母相同時才比較召回率，而且比的是裁決前的數字（`vs_single`）；可盲測的案例只有數十個，區間很寬，不能當作普遍結論。

## 四、驗收門檻

- 保留集（held-out）**高風險召回率不低於最佳單模型**；整體召回率目標 **+10 個百分點**；最終發現**精確率 ≥ 80%**。附樣本數與不確定性，不宣稱小樣本能證明全面安全。
  - 與單模型的召回率比較以**裁決前**的數字為準（`compare_reviews.py` 的 `pre_ruling`、`vs_single`，#577）：人工裁決修正的是分歧，那是人的工作，不是第二個模型的增益。裁決後的數字與交人工的件數（人工成本）另外報告。
  - 程式判定內建於 `scripts/compare_reviews.py` 的 `acceptance` 區塊（#371）：高風險案例沿用 `scripts/review_risk.py` 分類；精確率以 Wilson 95% 區間、整體與高風險召回率差以配對比例差（Agresti-Min 95% 區間）判定。區間跨過門檻、樣本數不足或報告非 `complete` 時一律記為 `inconclusive`（無法判定），不誤判為通過。
- 每件正式發現都有可追溯證據；有 CVSS 的案件都有完整向量且計算可重現（由 `scripts/cvss.py` 確定性計分並經 `gate_result.py` 驗證一致，見 docs/10）。
- **XSS 與 CSP 分別測試**；授權包含跨角色與跨租戶；供應鏈包含套件、建置與發布三層。
- API 失敗、工具逾時、缺帳號／文件、環境無法啟動時標示 `incomplete`，**不產生「通過」**。
- 修復驗證使用新版本，重跑原失敗案例與相關安全對照，確認漏洞關閉且控制未退化（`retest_result`）。

## 五、交付物

完整控制矩陣、審查角色與提示、證據與評分規範、JSON/SARIF 格式、測試案例集、試點比較報告，以及修復與例外處理手冊。精確模型版本於啟動時盤點（見 `config/providers.yaml`）。
