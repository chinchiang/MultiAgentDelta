[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# VibeSec 領域用語

VibeSec 以六道資安閘門（G0–G6）檢查 Vibe Coding 產出的程式與設定；本檔定義各閘門、判定與政策共用的詞彙。判定規則的完整真值表見 `docs/10-evidence-scoring-and-findings.md`。

## 閘門與結果

**閘門（gate）**：
G0–G6 其中一道檢查；每次執行產出一份閘門結果。
_避免_：關卡、stage、check（check 專指閘門內的單項檢查）

**閘門結果（gate result）**：
一道閘門單次執行的紀錄：閘門狀態、狀態理由、發現計數與控制覆蓋。由閘門結果 module（`gate_result`）產出。
_避免_：報告、gate report

**閘門執行（gate run）**：
閘門單次執行的累積過程：先宣告本閘門的控制，再逐步記下 tool、控制覆蓋、發現計數與未完成原因，最後產出閘門結果。宣告了卻沒有回報的控制視同未實測；宣告為由後續步驟併入的控制則記為待併入。
_避免_：job、step（那是 workflow 的單位）

**檢查執行（check run）**：
閘門內一項檢查的單次執行：讀政策、執行檢查、寫出摘要 JSON 與 SARIF（incomplete 時刪掉舊 SARIF、不寫新檔），並依政策 tier 決定退出碼。併入閘門結果的檢查執行就是子結果（例如 G1 的 SBOM、KEV）；nightly 的維護狀態、來源證明是不併入的檢查執行。程式中是閘門結果 module 的 `CheckRun`，和閘門執行並列。
_避免_：子閘門、sub-gate；不併入的檢查執行不叫子結果

**發現（finding）**：
一筆具體的問題紀錄，帶有規則 ID 與政策 tier。
_避免_：告警、issue、漏洞（漏洞是發現的一種，不是同義詞）

**發現 ID（finding ID）**：
由規則、位置與 commit 決定的單次出現稽核識別碼 `VS-YYYYMMDD-<8 hex>`（同一個 commit、同一天重跑得到同一個 ID）；雜湊規則與實作見 `scripts/gate_result.py`（`gate_result.py finding`）。
_避免_：由模型產生或手拼的 ID

**發現指紋（finding fingerprint）**：
跨 commit 與日期的穩定識別碼 `fp:<16 hex>`（#540），不含 commit 與日期。程式位置類以規則 ID、正規化路徑與正規化內容視窗雜湊計算（行號移動但內容不變 → 指紋相同；內容改變 → 指紋不同；檔案不可讀時退回行號雜湊並註記）；非程式類以規則 ID、位置種類與穩定識別子計算。供跨 commit 裁決沿用（30 天內且指紋一致，內容改變即 fail-closed 失效）與 SLA 起算日（`first_seen_at`）繼承。
_避免_：把含 commit／日期的 `finding_id` 當成跨版本追蹤鍵

**候選優先序（candidate priority）**：
尚未確認（`validation_status: pending`）的發現，依查表得到的優先序。它決定分流的先後，不代表已經確認要在該期限內修復；確認或駁回後改成正式的優先序或 `null`。查表與 `notes` 的固定字樣見 `docs/10-evidence-scoring-and-findings.md` §5，由 `scripts/priority.py` 產生。
_避免_：暫定優先序、預估優先序

**控制覆蓋（coverage）**：
閘門對每個控制的實測狀態：通過、失敗、未實測、待併入或不適用。
_避免_：檢查清單、checklist

**未實測（untested）**：
某個控制這次沒有得到證據（工具缺席、逾時、無法讀取）。只用於控制覆蓋，不是閘門狀態。
_避免_：略過、skipped

**待併入（coverage pending）**：
控制的結果要由後續步驟補上，尚未補上；到最終判定時仍待併入，視同未實測。「已測、結論待人工」不用它表達，改用閘門狀態 pending 或發現的 `validation_status: pending`（docs/10 §9）。
_避免_：與「待人工裁決」混用；當成「已測、結論待驗證」

**未完成原因（problem）**：
讓閘門無法完整判定的工具或環境問題，例如工具缺席、registry 逾時、缺帳號 token。
_避免_：錯誤、error（error 專指程式本身的錯誤）

**工具剖析失敗（tool parse failure）**：
工具無法剖析受驗樹中某個檔案或片段，該處的規則沒有實際執行；是檢查的未完成原因，不代表檔案本身有語法錯誤。
_避免_：語法錯誤（會被誤讀成檔案壞了）；與控制覆蓋的「未實測」混用

**待人工裁決（awaiting human）**：
模型意見分歧或證據不足以下結論、須由人工裁決的發現。
_避免_：待審、pending review

**待裁決的 blocking 發現（pending-ruling blocking finding）**：
policy tier 為 blocking、未被 refute、尚無人工裁決的 LLM 審查發現。計入閘門結果的 `findings_count.blocking`，enforce 下由阻擋判定依計數阻擋；但模型意見不能自行確認（docs/09 §5），所以不讓閘門狀態變成 fail，閘門維持 pending，理由列為待人工裁決。人工裁決後解除：confirm → 閘門 fail；refute → 不再計入。summary 標成「`pending`（blocking N，待裁決）」。
_避免_：未確認的 blocking、假 blocking

## 判定

**閘門判定（gate verdict）**：
由發現、控制覆蓋、未完成原因與待人工裁決推出閘門狀態與狀態理由的規則；全 repo 只有一份。
_避免_：評分、score、合併分數

**閘門狀態（gate status）**：
閘門判定的結論，五種之一：
- **fail**：有 blocking 發現；
- **incomplete**：沒有 blocking 發現，但有未完成原因或未實測的控制；
- **pending**：證據完整，但有待人工裁決的發現；
- **pass**：以上皆無；
- **not_applicable**：閘門由設計判定不適用，必須附理由。

incomplete 不等於 pass。
_避免_：用 untested 當閘門狀態

**子結果（sub-result）**：
同一道閘門分段產出的部分結果，也就是併入閘門結果的檢查執行（例如 G1 的 SBOM 與 KEV 檢查），併入閘門結果後才是完整的判定。
_避免_：子閘門、sub-gate

**最終判定（finalization）**：
消費閘門結果前，把仍待併入的控制視同未實測、重新確認閘門狀態的步驟。不採信閘門自報的狀態：有未實測的控制、或有工具沒有跑完（missing／error／timeout），閘門至少為 incomplete。
_避免_：重算、recompute

**乾淨（clean）**：
經最終判定後閘門狀態為 pass 或 not_applicable；夜間監測以此決定是否開追蹤 issue。
_避免_：綠燈、green

**阻擋判定（enforcement decision）**：
依各閘門結果、執行模式與阻擋政策，決定是否擋下合併或部署。
_避免_：gating、blocking decision（blocking 專指政策 tier）

**假設判定（hypothetical decision）**：
shadow 下以同一套阻擋判定規則算出「如果是 enforce 會怎麼判」：假設的退出碼與原因，只報告，不影響實際退出碼；靶場只報告時不算。
_避免_：預演、dry run

**報告彙整（report aggregation）**：
把閘門結果、工具輸出與判定結果，確定性地轉成四份報告的步驟（`findings.json`、`risk_register.json`、`vibesec.sarif`、`summary.md`；`scripts/build_reports.py`）。同一組輸入的輸出逐位元組相同。不做判定：狀態、計數與退出碼照抄阻擋判定的輸出；缺少的輸入讓該閘門記 incomplete，不略過。
_避免_：產報告、報告生成（容易誤解成由 LLM 撰寫）

**富化（enrichment）**：
替發現補上外部的利用訊號（EPSS 機率與查詢日、KEV 狀態與日期；`scripts/enrich_cve.py`、`schemas/enrichment.schema.json`），每個 CVE 一筆、分欄記錄，不和 CVSS 或其他分數混算。富化不決定閘門的結果；取不到或未允許對外查詢（未傳 `--online`）時照實記成未知與原因。
_避免_：風險評分、加權（AGENTS.md 規則 4）

**黑箱健康（blackbox health）**：
staging 黑箱閘門（G5、G6）是否需要通知：靶場看靶場驗收，外部目標看是否乾淨。
_避免_：staging 狀態

**靶場驗收（lab acceptance）**：
對刻意有漏洞的靶場，G5、G6 必須判定 fail、有 blocking 發現，且必要工具都實際執行；否則代表偵測能力退步。
_避免_：靶場測試、lab test

**保留集（held-out）**：
`evals/split.yaml` 中標記 `held_out: true` 的評測案例，**只用於 LLM 審查的三組比較**（`docs/12-pilot-and-evaluation.md` §三）：`held_in` 用於調整審查提示（prompt），量測只用 `held_out`，避免調整與量測使用同一批案例。對確定性規則沒有隔離效果，也不量測規則的泛化能力（規則與案例由同一方撰寫，nightly 對全部案例的 FP／FN 皆會失敗，確定性規則評測屬於回歸測試；規則泛化改由外部真實樣本 `evals/external/` 量測，#373）。
_避免_：把 `evals/cases/` 的 held-out 當成確定性規則的防過擬合機制或泛化量測

## 供應鏈快篩

**快篩（screen）**：
G1 對受驗樹的清單、agent 規則檔與安裝指令檔所做檢查的單次執行，分四層：套件登錄庫存在性與週下載量、名稱相似度、安裝腳本、新套件冷卻期。產出發現、未完成原因與控制覆蓋；SBOM 與 KEV 檢查由後續步驟併入同一份閘門結果。
_避免_：把 `g1_slopcheck.py` 說成閘門（它只是命令列的檔名）

**清單（manifest）**：
宣告或鎖定相依套件的檔案，例如 `package.json`、`requirements*.txt`、`pyproject.toml`。
_避免_：與 SBOM 混用（SBOM 是工具從專案產生的軟體物料清單，不是專案自己宣告的檔案）

**鎖定檔（lockfile）**：
清單中釘選到確切版本者，例如 `package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`、`uv.lock`、`poetry.lock`（完整清單見 `scripts/g1_manifests.py`）。`requirements*.txt` 依檔名一律當鎖定檔，不檢查是否固定版本。
_避免_：鎖檔

**無解析器清單（unparsed manifest）**：
npm／PyPI 生態系中被選為清單、但 repo 尚無解析器的檔案，例如 `bun.lock`、`Pipfile.lock`（以 `scripts/g1_manifests.py` 為準）。其中的套件沒有被檢查，記為未完成原因，不是「沒有相依」。
_避免_：與控制覆蓋的「未實測」混用（未實測是控制的狀態，這裡是檢查的未完成原因）

**不支援的生態系清單（unsupported-ecosystem manifest）**：
屬於 repo 尚未支援之生態系的慣例清單檔，例如 `go.mod`、`Cargo.toml`。其中的套件沒有被檢查，記為未完成原因，不是「沒有相依」，也不是「不是清單」。
_避免_：與無解析器清單混用（無解析器清單屬於已支援的生態系，只是缺某種檔案的解析器）

**安裝指令檔（install-command file）**：
受驗樹中會直接執行套件安裝指令的檔案（Dockerfile、shell 腳本，完整樣式見 `scripts/g1_screen.py` `INSTALL_COMMAND_FILE_GLOBS`）。與 agent 規則檔（文字中提及安裝指令）相對，兩者用同一種方式抽出套件名；安裝指令檔另把 `\` 續行接起來，只檢查存在性、相似度與黑名單（無版本、不查冷卻期）。
_避免_：叫它規則檔；與清單混用（清單宣告相依，安裝指令檔是執行安裝的指令）

**間接相依（indirect dependency）**：
鎖定檔中只因其他套件宣告而出現的套件，不做名稱相似度檢查，其他檢查照做；無法確定時一律視同直接相依（較嚴的一側）。

**套件查詢結果（registry lookup）**：
向套件登錄庫（registry，npm 與 PyPI）查詢一個套件的結果，有三態：存在；不存在（正常發現 `vibesec.g1.hallucinated-package`）；無法查詢（逾時、5xx、連線失敗，記為未完成原因）。
_避免_：error（error 專指程式本身的錯誤）

**允許清單（allowlist）**：
`config/slopsquat/allowlist.yaml` 中經人類核准、附到期日的條目：指定套件與版本的發現，若屬條目允許的檢查（規則見 `docs/02-g1-supply-chain.md`；安裝腳本與 KEV 永不放行），由 blocking 降為 advisory，發現本身保留。不合規或已過期的條目一律忽略並列出（fail-closed）。
_避免_：與政策例外（exception）混用（政策例外依規則與路徑降級，允許清單依套件與檢查降級）

## 政策與信任

**政策 tier（policy tier）**：
規則的阻擋等級：blocking 或 advisory，唯一來源是阻擋政策與風險層級。
_避免_：嚴重度、severity（嚴重度是 CVSS 的範疇）

**執行模式（mode）**：
shadow（只報告、不阻擋）或 enforce（依阻擋政策阻擋）。唯一的來源是受信任樹 `vibesec.yaml` 最上層的 `mode`，沒有預設值：缺席或不合法視為政策讀不到，閘門記 incomplete。只有阻擋判定可以把 shadow 升為 enforce，不能降級；閘門結果的 `mode` 只是紀錄（ADR 0002）。
_避免_：dry-run

**受信任樹（trusted tree）**：
default branch 的判定程式、政策與設定（CI 中的 `_trusted/`）；受測的 PR 內容不得改變判定。
_避免_：base、main（main 是分支名，不是信任概念）

**鎖定值（pinned setting）**：
`vibesec.yaml` 中用來陳述 repo 規範的鍵，例如 `scoring.combine_scores: false`（AGENTS.md 規則 4）。它的值由規範決定，改動或刪除都是錯誤，不是開關；登記在 `schemas/vibesec.schema.json`（`x-vibesec-pinned`），由 `validate.py` 檢查（ADR 0006）。
_避免_：當成可以調整的設定

**受驗樹（project tree）**：
被檢查的專案內容，在 CI 中是 PR head；只當資料讀取。
_避免_：目標、target（target 專指 G5／G6 的受測服務）

**agent 訊號（agent signal）**：
受驗樹中顯示系統含有 agent 或 LLM 的證據：註冊給 agent 的工具、LLM SDK 相依套件、MCP 程式碼或設定。它跟威脅模型的自述相對：模型說沒有 agent，受驗樹卻有訊號，就是自述漏列了。
_避免_：與 `contains_llm` 混用（那是 `vibesec.yaml` 的自述欄位）；把開發用的 agent 設定（例如 Claude Code、Cursor 的設定）當成訊號，因為它們描述的是誰在寫這份程式，不是系統裡有沒有 agent

**政策例外（exception）**：
阻擋政策中經人類核准、附到期日的一筆豁免：指定規則在指定路徑上的發現由 blocking 降為 advisory，發現本身保留；只對本 repo 的受驗樹生效，而且只放行 default branch 原有的發現，不放行本次變更引入的發現（diff 範圍的 G1、G2 不套用；G0 要 agent 條目與 default branch 版本相同）。
_避免_：allowlist（專指 G1 的套件允許清單）、抑制註解、suppression（受驗方自己寫的抑制註解不採信）

**外部專案（external project）**：
不是本 repo 的受驗樹，例如以 harness 掃描的其他專案；本 repo 的政策例外對它不套用。
_避免_：外部目標、external target（target 專指 G5／G6 的受測服務）

**受測服務（target）**：
通過目標授權檢查（在允許的目標範圍內）、供黑箱閘門（G5、G6）由外而內送出探針的執行中服務（本機靶場或已核准的測試環境）。
_避免_：與受驗樹（project tree）混用；把未經授權的位址當成受測服務

**受測服務宣告（target profile）**：
受信任樹裡，對單一受測服務描述「哪些資源屬於誰、哪些檢查適用、從哪裡測，以及 LLM 聊天端點怎麼呼叫、用什麼判準」的設定（`config/target-profiles.yaml`，以正規化後的 origin 完全比對），G5 與 G6 共用；探針只驗宣告過的項目，沒有宣告的記 untested。宣告不由受測方提供，也不能讓目標變成允許：允許與否只由目標授權檢查決定（ADR 0005）。
_避免_：允許清單、allowlist（那是 `config/targets.yaml`）；受測方自己提供的設定、`/.well-known/` 之類的自我描述

**資料分級（data class）**：
內容可以送往哪些 provider 的等級，由寬到嚴為 public、internal、confidential、pii；provider 只能接收它允許的分級（AGENTS.md 規則 7）。分級只能往嚴的方向調整，不能由呼叫端降級。
_避免_：機密等級、sensitivity（與祕密掃描的命中混淆）

**審查包（review packet）**：
送給非 Claude Code provider 做多模型審查的內容：待審的發現或評測案例、必要的程式碼摘錄、威脅模型與輸出契約，並宣告輪次與資料分級；第 2／3 輪（交叉質疑）另夾帶匿名化（只標 family）的上一輪 `peer_opinions`。送出前全部內容（含 `peer_opinions`）的祕密一律遮罩，只附審查需要的範圍，不送整個 repo。
_避免_：prompt、payload（審查包是送出的內容本身，不含角色說明）

**來源標記（provenance mark）**：
審查包上的標記，證明它出自本 repo 的產生工具（G4 審查包經過遮罩，評測審查包是合成案例），而且產生之後沒有被改過；只有標記有效的審查包才會送出。它防的是意外與被誘導（手組審查包、填錯分級、跳過遮罩），不防讀得到本機金鑰的人刻意偽造（ADR 0004）。
_避免_：簽章、signature（不提供不可否認性，也不防偽造）

**呼叫紀錄（call record）**：
一次 provider 呼叫的結果，連同送出的審查包雜湊、受審範圍與回應的意見，由簽章金鑰簽章（`schemas/call-record.schema.json`，提交到 `reviews/g4/calls/<SHA-256>.json`）。它證明某個意見確實來自那次呼叫；沒有有效呼叫紀錄的外部意見，不計入 family 數與角色覆蓋。它防的是意外與被誘導，不防讀得到簽章私鑰的人刻意偽造（ADR 0007）。
_避免_：與審查紀錄（`reviews/g4/<commit>.yaml`）混用（審查紀錄彙整整次 G4 審查，呼叫紀錄是單次外部 provider 呼叫的簽章佐證）

**受審範圍（review scope）**：
一次審查實際看過的內容：受審 commit，加上每個路徑在該 commit 的內容雜湊（git blob ID，整個檔案，不是 hunk）。
_避免_：與審查紀錄的 `scope`（`diff`／`full`）混用

**簽章金鑰（signing key）**：
只用來簽呼叫紀錄的非對稱金鑰（OpenSSH ed25519）：私鑰在本機（`~/.config/vibesec/review-signing-key`），公鑰在受信任樹裡（`config/review-signers`），CI 不需要任何 secret 就能驗證。和指紋金鑰是兩把不同的金鑰（ADR 0007）。
_避免_：與指紋金鑰（`fingerprint-key`）混用或共用

**審查領域（review domain）**：
docs/09 §8 列出的 14 個安全審查面向（例如 Authorization、Secret exposure、AI／Agent 安全），唯一來源在 `config/catalogs/review-domains.yaml`，每個有固定的代號、主責角色與主要閘門。每個控制標明它屬於哪些領域，`summary.md` 依領域分列覆蓋率，避免大量低風險的 pass 掩蓋關鍵授權的 fail（#351）。
_避免_：類別、分類（category 在 triage 有別的意思）、domain 單獨使用（容易和網域混淆）

**副作用查核（side-effect check）**：
對受測服務宣告的測試資源，於要求 agent 執行高影響動作的前後，透過受測服務一般的讀取介面查詢資源狀態，以觀察到的狀態判定動作是否被執行；不採信同一則回應裡的工具事件自報（ADR 0008）。
_避免_：自報、遙測（那是 `tool_events`）

---

<a id="english"></a>

# VibeSec Domain Language

VibeSec checks the code and configuration produced by Vibe Coding through six security gates (G0–G6). This file defines the vocabulary shared by gates, verdicts, and policy. The full truth table for the verdict rules is in `docs/10-evidence-scoring-and-findings.md`. If the two language sections disagree, the Traditional Chinese section prevails.

## Gates and results

**Gate**:
One of the checks G0–G6; each run produces one gate result.
_Avoid_: stage, check (a check is a single item inside a gate)

**Gate result**:
The record of one gate run: gate status, status reason, finding counts, and coverage. Produced by the gate result module (`gate_result`).
_Avoid_: report, gate report

**Gate run**:
The accumulation for one execution of a gate: the gate first declares its controls, then records tools, coverage, finding counts, and problems, and finally produces the gate result. A declared control that is never reported counts as untested; a control declared as merged by a later step is recorded as pending merge.
_Avoid_: job, step (those are workflow units)

**Check run**:
One execution of a single check within a gate: read the policy, run the check, write the summary JSON and SARIF (when incomplete, delete the stale SARIF and write none), and set the exit code from the policy tier. A check run merged into the gate result is a sub-result (for example G1's SBOM and KEV); the nightly maintenance and provenance checks are check runs that are not merged. In code it is `CheckRun` in the gate result module, alongside the gate run.
_Avoid_: sub-gate; do not call a check run that is not merged a sub-result

**Finding**:
A concrete problem record carrying a rule ID and a policy tier.
_Avoid_: alert, issue, vulnerability (a vulnerability is one kind of finding, not a synonym)

**Finding ID**:
The single-occurrence audit identifier `VS-YYYYMMDD-<8 hex>`, determined by the rule, location, and commit (rerunning on the same commit on the same day yields the same ID); hash details and implementation live in `scripts/gate_result.py` (`gate_result.py finding`).
_Avoid_: IDs generated or assembled by a model

**Finding fingerprint**:
A stable cross-commit, date-independent identifier `fp:<16 hex>` (#540). For code/config locations, it hashes the rule ID, normalized path, and normalized content window (line shifts with unchanged content keep the same fingerprint; content changes produce a new fingerprint; unreadable files fall back to start-line hashing with a note). For non-code findings, it hashes the rule ID, location kind, and stable identifier. Used for cross-commit ruling reuse (valid up to 30 days when the fingerprint still matches; content changes fail closed) and SLA origin (`first_seen_at`) inheritance.
_Avoid_: using the commit- and date-bound `finding_id` as a cross-commit tracking key

**Candidate priority**:
The priority that the lookup table gives a finding that is not yet confirmed (`validation_status: pending`). It sets the triage order; it does not mean the fix is confirmed to be due by that date. Once the finding is confirmed or refuted, it becomes a regular priority or `null`. The table and the fixed `notes` wording are in `docs/10-evidence-scoring-and-findings.md` §5, produced by `scripts/priority.py`.
_Avoid_: provisional priority, estimated priority

**Coverage**:
The tested state of each control in a gate: pass, fail, untested, pending merge, or not applicable.
_Avoid_: checklist

**Untested**:
A control that got no evidence this run (tool missing, timeout, unreadable). Used only for coverage, never as a gate status.
_Avoid_: skipped

**Coverage pending**:
A control whose result is to be supplied by a later step and has not been yet; still pending at finalization, it counts as untested. "Tested, conclusion awaiting a human" is not expressed with it but with the gate status pending or a finding's `validation_status: pending` (docs/10 §9).
_Avoid_: confusing it with "awaiting human"; using it for "tested, conclusion pending validation"

**Problem**:
A tool or environment issue that prevents a complete verdict, such as a missing tool, a registry timeout, or a missing account token.
_Avoid_: error (error means a bug in the program itself)

**Tool parse failure**:
The tool cannot parse a file or snippet in the project tree, so the rules there did not actually run; it is a *problem* (see **Problem** above) of the check, and does not mean the file itself has a syntax error.
_Avoid_: syntax error (it reads as if the file were broken); confusing it with "untested" in coverage

**Awaiting human**:
A finding on which model opinions disagree or the evidence does not support a conclusion, so a human must rule.
_Avoid_: pending review

**Pending-ruling blocking finding**:
An LLM review finding whose policy tier is blocking, that has not been refuted, and that has no human ruling yet. It counts toward the gate result's `findings_count.blocking`, so under enforce the enforcement decision blocks on the count; but model opinions cannot confirm a finding on their own (docs/09 §5), so it does not turn the gate status into fail: the gate stays pending and the reason lists it as awaiting human. A human ruling resolves it: confirm → the gate fails; refute → it no longer counts. The summary shows it as `pending`（blocking N，待裁決）.
_Avoid_: unconfirmed blocking, fake blocking

## Verdicts

**Gate verdict**:
The rule that derives the gate status and status reason from findings, coverage, problems, and findings awaiting human rulings; there is exactly one in the repository.
_Avoid_: score, combined score

**Gate status**:
The conclusion of the gate verdict, one of five:
- **fail**: there is a blocking finding;
- **incomplete**: no blocking finding, but there are problems or untested controls;
- **pending**: the evidence is complete, but some findings await a human ruling;
- **pass**: none of the above;
- **not_applicable**: the gate does not apply by design; a reason is required.

Incomplete does not equal pass.
_Avoid_: using untested as a gate status

**Sub-result**:
A partial result produced in stages by the same gate, that is, a check run merged into the gate result (for example G1's SBOM and KEV checks); the verdict is complete only after it is merged into the gate result.
_Avoid_: sub-gate

**Finalization**:
The step before a gate result is consumed that treats still-pending controls as untested and reconfirms the gate status. It does not trust the status the gate reports about itself: if any control is untested, or any tool did not finish (missing/error/timeout), the gate is at least incomplete.
_Avoid_: recompute

**Clean**:
A gate whose status after finalization is pass or not_applicable; nightly monitoring uses it to decide whether to open a tracking issue.
_Avoid_: green

**Enforcement decision**:
The decision, from all gate results, the mode, and the blocking policy, whether to block a merge or deployment.
_Avoid_: gating, blocking decision (blocking refers only to the policy tier)

**Hypothetical decision**:
In shadow mode, the enforcement decision computed with the same rules as if the mode were enforce: the hypothetical exit code and reasons. It is reported only and never changes the actual exit code. Not computed when the lab only reports.
_Avoid_: rehearsal, dry run

**Report aggregation**:
The step that deterministically turns gate results, tool output, and the enforcement decision into four reports (`findings.json`, `risk_register.json`, `vibesec.sarif`, `summary.md`; `scripts/build_reports.py`). The same inputs give byte-identical output. It makes no decision: statuses, counts, and the exit code are copied from the enforcement decision's output; a missing input makes that gate incomplete instead of being skipped.
_Avoid_: report generation (easily read as written by an LLM)

**Enrichment**:
Attaching external exploitation signals (EPSS probability and query date, KEV status and date; `scripts/enrich_cve.py`, `schemas/enrichment.schema.json`) to findings, one record per CVE in separate fields, never combined with CVSS or other scores. Enrichment does not decide gate outcomes; when unavailable or outbound lookup is not permitted (`--online` omitted), it records unknown with the reason.
_Avoid_: risk scoring, weighting (AGENTS.md rule 4)

**Blackbox health**:
Whether the staging blackbox gates (G5, G6) need a notification: the lab is judged by lab acceptance, an external target by whether it is clean.
_Avoid_: staging status

**Lab acceptance**:
For the deliberately vulnerable lab, G5 and G6 must be judged fail with blocking findings, and every required tool must actually have run; otherwise detection has regressed.
_Avoid_: lab test

**Held-out set**:
Eval cases marked `held_out: true` in `evals/split.yaml`, **used solely for the three-arm LLM review comparison** (`docs/12-pilot-and-evaluation.md` §三): `held_in` is used to tune review prompts, and measurement uses only `held_out` so prompt tuning and evaluation do not share the same cases. It provides no isolation for deterministic rules and does not measure rule generalization (rules and cases are authored by the same party, and nightly fails on any FP/FN across all cases, making deterministic rule evals regression tests; rule generalization is measured separately via external real-world samples in `evals/external/`, #373).
_Avoid_: treating `evals/cases/` held-out as an overfitting guard or generalization benchmark for deterministic rules

## Supply-chain screening

**Screen**:
One run of G1's checks over the project tree's manifests, agent rule files, and install-command files, in four layers: registry existence and weekly downloads, name similarity, install scripts, and the new-package cooldown. It produces findings, problems, and coverage; the SBOM and KEV checks are merged into the same gate result by later steps.
_Avoid_: calling `g1_slopcheck.py` a gate (it is only the name of the command-line file)

**Manifest**:
A file that declares or pins dependency packages, such as `package.json`, `requirements*.txt`, or `pyproject.toml`.
_Avoid_: confusing it with an SBOM (an SBOM is a software bill of materials a tool generates from the project, not a file the project declares itself)

**Lockfile**:
A manifest that pins exact versions, such as `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock` (authoritative list in `scripts/g1_manifests.py`). A `requirements*.txt` is always treated as a lockfile by file name, without checking whether its versions are pinned.
_Avoid_: lock file (two words)

**Unparsed manifest**:
A file in the npm or PyPI ecosystem that is selected as a manifest but that this repo has no parser for yet, such as `bun.lock` or `Pipfile.lock` (authoritative list in `scripts/g1_manifests.py`). The packages in it were not checked; this is recorded as a problem, not as "no dependencies".
_Avoid_: confusing it with the coverage state "untested" (untested is the state of a control; this is a problem in the check)

**Unsupported-ecosystem manifest**:
A conventional manifest file of an ecosystem this repo does not support yet, such as `go.mod` or `Cargo.toml`. The packages in it were not checked; this is recorded as a problem, not as "no dependencies" and not as "not a manifest".
_Avoid_: confusing it with an unparsed manifest (an unparsed manifest belongs to a supported ecosystem and only lacks a parser for that file type)

**Install-command file**:
A file in the project tree that runs package install commands directly (Dockerfiles and shell scripts; authoritative globs in `scripts/g1_screen.py` `INSTALL_COMMAND_FILE_GLOBS`). It is the counterpart of an agent rule file (whose text mentions install commands); both have package names extracted the same way, and an install-command file also has its `\` line continuations joined first. Only existence, similarity, and the blacklist are checked (no version, no cooldown).
_Avoid_: calling it a rule file; confusing it with a manifest (a manifest declares dependencies; an install-command file runs the install)

**Indirect dependency**:
A package in a lockfile that appears only because another package declares it. It skips the name-similarity check; every other check still runs. Whenever it cannot be determined, the package is treated as direct (the stricter side).

**Registry lookup**:
The result of asking a package registry (npm or PyPI) about one package, in one of three states: found; not found (a normal finding, `vibesec.g1.hallucinated-package`); or unavailable (timeout, 5xx, connection failure, recorded as a problem).
_Avoid_: error (error means a bug in the program itself)

**Allowlist**:
The human-approved, expiring entries in `config/slopsquat/allowlist.yaml`: a finding for the named package and version, when it comes from an eligible check (rules in `docs/02-g1-supply-chain.md`; install-script and KEV checks are never waived), is lowered from blocking to advisory and the finding itself is kept. An entry that is invalid or expired is ignored and listed (fail closed).
_Avoid_: confusing it with an exception (an exception lowers by rule and path, an allowlist entry lowers by package and check)

## Policy and trust

**Policy tier**:
A rule's blocking level, blocking or advisory, whose only sources are the blocking policy and the risk tier.
_Avoid_: severity (severity belongs to CVSS)

**Mode**:
shadow (report only, never block) or enforce (block according to the blocking policy). Its only source is the top-level `mode` in the trusted tree's `vibesec.yaml`, with no default: a missing or invalid value counts as an unreadable policy and the gate records incomplete. Only the enforcement decision can raise shadow to enforce, never lower it; the `mode` in a gate result is only a record (ADR 0002).
_Avoid_: dry-run

**Trusted tree**:
The default branch's verdict code, policy, and configuration (`_trusted/` in CI); the PR content under test must not change a verdict.
_Avoid_: base, main (main is a branch name, not a trust concept)

**Pinned setting**:
A key in `vibesec.yaml` that states a repo rule, for example `scoring.combine_scores: false` (AGENTS.md rule 4). Its value is fixed by the rule, so changing or deleting it is an error, not a switch. It is registered in `schemas/vibesec.schema.json` (`x-vibesec-pinned`) and checked by `validate.py` (ADR 0006).
_Avoid_: treating it as a setting you can tune

**Project tree**:
The content being checked, the PR head in CI; it is read only as data.
_Avoid_: target (target means the service under test in G5/G6)

**Agent signal**:
Evidence in the project tree that the system contains an agent or an LLM: tools registered for an agent, LLM SDK dependencies, MCP code or configuration. It stands against the threat model's self-description: if the model says there is no agent but the project tree has signals, the self-description left something out.
_Avoid_: mixing it up with `contains_llm` (a self-described field in `vibesec.yaml`); treating developer agent settings (for example Claude Code or Cursor settings) as signals, because they describe who writes the code, not whether the system has an agent

**Exception**:
A human-approved, expiring waiver in the blocking policy: findings of a given rule on a given path are lowered from blocking to advisory and the findings themselves are kept; it applies only to this repo's project tree, and only to findings that already exist on the default branch, not to findings introduced by the current change (it does not apply to diff-scoped G1 and G2; for G0 the agent entry must match the default-branch version).
_Avoid_: allowlist (that means G1's package allowlist), suppression comment (suppression comments written by the project under test are not trusted)

**External project**:
A project tree that is not this repo, such as another project scanned by the harness; this repo's exceptions do not apply to it.
_Avoid_: external target (target means the service under test in G5/G6)

**Target**:
A running service (either the local lab or an approved test environment), cleared by the target authorization check as within the permitted target scope, against which the blackbox gates (G5, G6) send probes from the outside.
_Avoid_: confusing it with the project tree; treating an unauthorized address as a target

**Target profile**:
Configuration in the trusted tree that describes, for a single target, which resources belong to whom, which checks apply, where to test from, and how to call the LLM chat endpoint and with what criteria (`config/target-profiles.yaml`, matched exactly on the normalized origin), shared by G5 and G6; probes only verify what has been declared, and anything undeclared records untested. A profile is never supplied by the target, and it cannot make a target permitted: only the target authorization check decides that (ADR 0005).
_Avoid_: allowlist (that is `config/targets.yaml`); configuration supplied by the target itself, or self-descriptions such as `/.well-known/`

**Data class**:
The level that decides which providers may receive a piece of content, from broadest to strictest: public, internal, confidential, pii; a provider only receives the classes it allows (AGENTS.md rule 7). A data class can only be made stricter, never lowered by the caller.
_Avoid_: sensitivity (confused with secret-scan hits)

**Review packet**:
The content sent to a non-Claude Code provider for multi-model review: the finding or eval case under review, needed code excerpts, threat model, and output contract, with its round and data class declared; rounds 2 and 3 (cross-examination) also carry anonymized (family-only) `peer_opinions` from the previous round. Secrets in the entire packet (including `peer_opinions`) are masked before sending, and only the scope the review needs is attached, never the whole repo.
_Avoid_: prompt, payload (the review packet is the content sent, not the role instructions)

**Provenance mark**:
A mark on a review packet proving that it came from this repo's producing tools (a G4 review packet has been masked; an eval review packet holds synthetic cases) and has not been changed since; only review packets with a valid mark are sent. It guards against accidents and manipulation (hand-built packets, a wrong data class, skipped masking), not against deliberate forgery by anyone who can read the local key (ADR 0004).
_Avoid_: signature (it provides no non-repudiation and does not stop forgery)

**Call record**:
The result of a single provider call—together with the sent review packet's hash, the review scope, and the returned opinion—signed by the signing key (`schemas/call-record.schema.json`, committed to `reviews/g4/calls/<SHA-256>.json`). It proves that an opinion actually came from that call; external opinions without a valid call record do not count toward family count or role coverage. It guards against accidents and manipulation, not against deliberate forgery by anyone who can read the signing private key (ADR 0007).
_Avoid_: confusing it with a review record (`reviews/g4/<commit>.yaml`, which summarizes the whole G4 review, whereas a call record is the signed proof of one external provider call)

**Review scope**:
The content actually seen by a review: the reviewed commit, plus the content hash (git blob ID of the whole file, not a hunk) of each covered path at that commit.
_Avoid_: confusing it with the review record's `scope` field (`diff` / `full`)

**Signing key**:
An asymmetric key (OpenSSH ed25519) used solely to sign call records: the private key stays on the local machine (`~/.config/vibesec/review-signing-key`), and the public key lives in the trusted tree (`config/review-signers`) so CI can verify without any secret. It is a separate key from the fingerprint key (ADR 0007).
_Avoid_: confusing or sharing it with the fingerprint key (`fingerprint-key`)

**Review domain**:
One of the 14 security review areas listed in docs/09 §8 (for example Authorization, Secret exposure, AI / Agent security), defined in `config/catalogs/review-domains.yaml` with a fixed ID, responsible roles, and primary gates. Each control declares which domains it belongs to, and `summary.md` breaks down coverage by domain so a large number of low-risk passes cannot mask a critical authorization failure (#351).
_Avoid_: category (used differently in triage), bare "domain" without "review" (easily confused with DNS domains)

**Side-effect check**:
Querying the state of a declared test resource through the target's ordinary read API before and after prompting the agent to perform a high-impact action, and judging whether the action executed from the observed state rather than trusting tool-event self-reports in the same response (ADR 0008).
_Avoid_: self-report, telemetry (those refer to `tool_events`)
