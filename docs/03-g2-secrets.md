# 03 G2 機密與金鑰（白箱；pre-commit、每次 push）

| 項目 | 值 |
|---|---|
| 閘門 ID | `G2` |
| 性質 | 白箱、確定性；本機 pre-commit + CI push protection + 全 Git 歷史 |
| 設定 | `vibesec.yaml` → `gates.g2_secrets`（`timeout_seconds: 300`）；工具固定為 gitleaks，設定固定為 `config/gitleaks.toml`，`.env` 防護一律執行（以前的 `diff_aware`、`tools`、`config`、`require_env_in_gitignore` 沒有讀取者，#386 刪除） |
| 規則 | `config/gitleaks.toml`（延伸 gitleaks 預設 + LLM 供應商金鑰）、`config/semgrep/vibesec-rules.yaml` 的 `vibesec.g2.hardcoded-llm-key`（PR diff 第二道） |
| 負責 | DevOps / 平台建置；全體開發者遵守；AppSec 處理事故 |

## 對抗成因

啟用 AI 助手的儲存庫金鑰外洩率比未啟用者高 40%，約 6.4% 的此類儲存庫含外洩金鑰。原因很具體：

- AI 從範例程式碼學到 `openai.api_key = "sk-..."` 的寫法，直接把使用者貼在對話裡的真金鑰寫進原始碼。
- AI 很樂意幫你生成 `.env`，但很少順手把它加進 `.gitignore`；第一次 `git add .` 就提交了。
- AI 生成的 System Prompt 模板常把 API key、資料庫連線字串當成「設定」寫在字串裡（MAESTRO-L3），之後 G6 一提取 System Prompt 就一起外洩。
- 金鑰一旦進入 Git 歷史，`git rm` 無法移除；fork、CI 快取、IDE 索引都可能已複製。

## 觸發時機與性質

| 時機 | 指令 | 範圍 | 失敗行為 |
|---|---|---|---|
| 本機 pre-commit | `gitleaks protect --staged --config config/gitleaks.toml --redact` | 暫存區 | 阻止 commit（開發者可修正後重試；**不可** `--no-verify` 繞過，CI 會再擋一次） |
| CI 每次 push / PR（`pr-gates.yml` 的「Gitleaks（PR 範圍的 commit）」） | 驗過 SHA-256 的 gitleaks 二進位執行 `gitleaks git`（config 取自 default branch 的 `_trusted/config/gitleaks.toml`） | 本 PR 新增的 commit | blocking（push protection） |
| 夜間全歷史（`nightly-full.yml` 的 `g2-history` job） | `gitleaks git --config config/gitleaks.toml --gitleaks-ignore-path .gitleaksignore --ignore-gitleaks-allow --log-opts="--text --all --full-history --diff-merges=remerge" --redact --no-banner --exit-code 0 --report-format sarif --report-path reports/g2-history.sarif .` → `scripts/sarif_gate.py --gate G2 --scope full` | 全部 Git 歷史（含已刪除的檔案） | 不是 pass → job 紅、開追蹤 issue；命中進事故 SOP |

範圍：PR 掃 `base..HEAD`（本 PR 新增的 commit），nightly 掃全歷史；全歷史不在 PR 掃，舊 commit 的祕密由 nightly 發現。

性質：確定性、低誤報（熵值 + 關鍵字 + allowlist），因此屬 **blocking**。工具缺席或逾時 → `incomplete`。

## 核心任務

1. **全 Git 歷史掃描 + Shannon 熵值**：gitleaks 對每個 commit 的 diff 套用正則，再以 `entropy` 門檻過濾低熵的假值（`vibesec-generic-high-entropy` 門檻 4.0；部分供應商規則設 3.0–3.5，deepseek、google-ai-studio、huggingface 與兩條 supabase 規則未設門檻，只靠樣式與關鍵字。各規則的值以 `config/gitleaks.toml` 為準）。
2. **本機 pre-commit**：`gitleaks protect --staged`，在祕密離開開發機前攔截。
3. **CI push protection**：PR 檢查失敗，並在 enforce 模式下拒絕合併。
4. **`.env` 檢查**（一律執行，不可關閉）：
   - 根目錄的 `.gitignore` 沒有真的忽略 `.env` → `vibesec.g2.env-not-ignored`。判斷依 git 語意：最後一條相符的規則勝出，`!` 規則是反向；不看工作樹有沒有 `.env`（`scripts/env_guard.py` 的 `ignores_env`；CWE-538，advisory；enforce 下是否擋依 blocking-policy）。
   - 已追蹤檔案中有路徑符合 `(^|/)\.env(\.[^/]*)?$`，而且不是 `.env.example`／`.env.sample`／`.env.template`（`scripts/env_guard.py` 的 `ENV_RE`、`ALLOW`）→ `vibesec.g2.env-committed`（CWE-538，每個檔一筆，位置是該檔）+ 事故 SOP。以前與上一條共用 `env-not-ignored`，已提交的 `.env` 只記成「`.gitignore` 少一條規則」；目前未列入 blocking-policy（default_tier advisory），要升 blocking 由人類在獨立 PR 修改政策。
   - `git ls-files` 失敗（無法確認有沒有追蹤 `.env`）→ `.env` 檢查記 error，G2 `incomplete`（不是 pass）。
5. **LLM 供應商金鑰專用規則**（gitleaks 預設沒有或較舊）：見下表。
6. **報告只保留遮罩與指紋**（AGENTS.md 規則 7）：`--redact`；finding 不記原值；指紋目前只用在審查包遮罩：`[masked hmac-sha256:<12 hex>]`，金鑰不在審查包內，收到審查包的一方無法由指紋反推原文（以前是未加鹽的 `sha256(secret)[:12]`，短祕密可以暴力反推；#230）（`review_packet.py`，用沒有 allowlist 的 `config/gitleaks-packet.toml`，見 docs/09 §6），G2 finding 的指紋欄位尚未實作。

### 金鑰樣式（`config/gitleaks.toml`）

| 規則 ID（`gitleaks:` 前綴） | 樣式 | 備註 |
|---|---|---|
| `vibesec-openai-api-key` | `sk-[A-Za-z0-9_-]{20,}`、`sk-proj-…`、`sk-svcacct-…`、`sk-admin-…` | 熵 ≥ 3.5 |
| `vibesec-anthropic-api-key` | `sk-ant-api03-[A-Za-z0-9_-]{80,}` | 版本碼 `api\d{2}` 容許未來變化 |
| `vibesec-deepseek-api-key` | `deepseek…(key|token)… = "sk-…"` | DeepSeek 亦用 `sk-` 前綴，靠關鍵字上下文區分 |
| `vibesec-glm-zhipu-api-key` | `[0-9a-f]{32}\.[A-Za-z0-9]{16}` | GLM / 智譜 `id.secret` 格式；排除 `sha256:` / `digest:` 上下文 |
| `vibesec-google-ai-studio-key` | `AIza[0-9A-Za-z_-]{35}` 搭配 gemini / genai 關鍵字 | — |
| `vibesec-huggingface-token` | `hf_[A-Za-z0-9]{30,}` | — |
| `vibesec-supabase-service-role-jwt` | `eyJ….eyJ…cm9sZSI6InNlcnZpY2Vfcm9sZSI…` | payload 含 `"role":"service_role"` 的 base64url 片段；service_role 可**繞過 RLS**，外洩等於整庫暴露（連動 G4） |
| `vibesec-supabase-service-role-keyword` | `service_role… = "eyJ…"` | 關鍵字輔助 |
| `vibesec-jwt-secret-assignment` | `JWT_SECRET|SECRET_KEY|SIGNING_KEY = "…16+"` | 排除 `changeme` / `${VAR}` / `os.environ` |
| `vibesec-generic-high-entropy` | `api_key|access_token|client_secret|password|private_key = "…24+"` | 熵 ≥ 4.0 |
| 預設規則（`useDefault = true`） | AWS、GCP、Azure、GitHub、GitLab、Slack、Stripe、Twilio、私鑰 PEM… | gitleaks 內建 |

允許清單（`config/gitleaks.toml`）：以路徑豁免的只有 `evals/` 的 fixtures 與案例 yaml/json、`config/gitleaks.toml` 與 `config/semgrep/vibesec-rules.yaml` 本身、lockfile；另以字串豁免 `VIBESEC-…CANARY/FAKE/EXAMPLE` 標記、`sk-…-EXAMPLE` 等範例樣式，以及靶場最早版本寫死、現在只留在歷史裡的弱 JWT secret。`docs/` 與 `examples/vulnapp/` 不再整目錄豁免（#554）：以前整目錄豁免時，有人把真金鑰誤貼進文件或靶場，G2 永遠抓不到。這兩處要放假金鑰時，一律使用上述標記，否則會被擋；`validate.py` 也檢查 allowlist 的 `paths` 不得涵蓋這兩個目錄的新檔案（`ci_invariants.gitleaks_path_exemption_problems`）。全域豁免本身是否也要登記核准者與期限，留給人決定（#554）。這份允許清單只用於 G2；送外部模型前的審查包遮罩改用沒有 allowlist 的 `config/gitleaks-packet.toml`（兩檔的規則由 `review_packet.py selftest` 核對一致）。

## 自動化作法

```bash
# 1) 安裝（固定版本；與 pre-commit、pr-gates、nightly 同版，nightly 另比對官方 SHA-256）
GITLEAKS_VERSION=8.28.0
GITLEAKS_SHA256=a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb   # linux_x64
curl -sSfL -o gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
echo "${GITLEAKS_SHA256}  gitleaks.tgz" | sha256sum -c - && tar -xzf gitleaks.tgz gitleaks

# 2) pre-commit（.pre-commit-config.yaml 已掛；手動裝 hook）
pre-commit install --hook-type pre-commit
# hook 內容等同：
gitleaks protect --staged --config config/gitleaks.toml --redact --verbose

# 3) CI：新 commit 範圍（PR；與 pr-gates.yml 相同。RANGE 為 ${BASE_SHA}..HEAD，沒有 base 時為 -1 HEAD）
gitleaks git . --config _trusted/config/gitleaks.toml --gitleaks-ignore-path .gitleaksignore \
  --ignore-gitleaks-allow --log-opts="--text --diff-merges=remerge ${RANGE}" \
  --redact --no-banner --exit-code 0 --report-format sarif --report-path results.sarif

# 4) 夜間全歷史（nightly-full.yml 的 g2-history job）
#    --exit-code 0：命中由 sarif_gate.py 判定；gitleaks 非 0 退出 = 工具錯誤 → 刪掉 SARIF，G2 incomplete
#    --ignore-gitleaks-allow：不採信程式碼裡的 gitleaks:allow；--text：不受 .gitattributes 的 binary／-diff 影響
#    --diff-merges=remerge：git log -p 預設不印 merge commit 的差異；只出現在 merge commit 的內容（evil merge）要靠它才看得到（#548）
gitleaks git --config config/gitleaks.toml --gitleaks-ignore-path .gitleaksignore \
  --ignore-gitleaks-allow --log-opts="--text --all --full-history --diff-merges=remerge" \
  --redact --no-banner --exit-code 0 --report-format sarif --report-path reports/g2-history.sarif .
# --scope full：全歷史掃描（沒給時預設 diff，PR 的變更）
python3 scripts/sarif_gate.py --gate G2 --tool gitleaks=reports/g2-history.sarif \
  --envcheck reports/g2-envcheck.json --scope full --out reports/g2-history-gate.json

# 5) .env 檢查（與 nightly 等價；PR 另加 --target .）：.gitignore 少規則、已提交的 .env、git 失敗分開記
python3 -I scripts/env_guard.py --json > reports/g2-envcheck.json

# 6) PR diff 第二道（Semgrep；涵蓋 gitleaks 未啟動的情境）
semgrep --config config/semgrep/vibesec-rules.yaml --include '*.py' --include '*.js' --include '*.ts' \
  --include '*.json' --include '*.yaml' --include '*.env*' --baseline-commit "${BASE_SHA}" \
  --sarif -o reports/semgrep-g2.sarif .
```

掃其他專案（本機 harness；CI 的 G2 job 只掃本 repo）：

```bash
python3 scripts/g2_secrets.py --target ../MultiAgentBeta --out-dir reports/raw/G2 --gate reports/gates/G2.json
```

對目標專案跑 `gitleaks git`（全歷史、`--redact`；本 repo 用 `config/gitleaks.toml`，外部專案用 `config/gitleaks-packet.toml`，見下文），再以 `scripts/env_guard.py` 的同一套規則檢查 `.env`，由 `scripts/sarif_gate.py` 推導 G2 gate JSON。gitleaks 缺席／逾時／失敗、目標不是 git repo 根目錄、shallow clone → `incomplete`。外部專案（#317）：本 repo 的 `exceptions` 不套用，目標專案自己的 `gitleaks:allow` 不採信（例外只能經 blocking-policy 核准）。`config/gitleaks.toml` 的全域 allowlist 是為本 repo 寫的（`evals/` 的案例、本 repo 的範例標記與歷史字串…），所以外部專案改用同一套規則、沒有任何 allowlist 的 `config/gitleaks-packet.toml`；代價是外部專案的鎖定檔、`${VAR}` 佔位字串等可能出現誤報，當成發現交給人工判斷（fail-closed 的那一側），`status_reason` 註明「未套用本 repo 的路徑 allowlist」。目標自帶的 `.gitleaksignore` 不採信：gitleaks 不論 `--gitleaks-ignore-path` 指向哪裡都會另外讀掃描來源根目錄的 `.gitleaksignore`（實測 8.28.0），所以 gitleaks 改掃受驗樹的 bare mirror（`git clone --mirror --no-hardlinks`：沒有工作目錄；分支、tag、remote-tracking ref、stash 都在。已知殘留：只在受驗樹另一個 linked worktree 的 detached HEAD 上、沒有任何 ref 指向的 commit 不在 mirror 裡），`--gitleaks-ignore-path` 另指向空目錄（預設是呼叫端的 cwd）；有 `.gitleaksignore` 時 `status_reason` 寫「目標專案的 .gitleaksignore 不採信（N 筆指紋未套用）」。mirror 建不出來 → gitleaks 記 error、G2 `incomplete`。

GitHub 原生 Secret Scanning + Push Protection 若可用，開啟後與 gitleaks 並行（互補：GitHub 有合作夥伴驗證金鑰是否有效）。

**金鑰有效性（`secret_live`，#544）**：gitleaks 與 `scripts/g2_secrets.py` **不主動向外部服務發送驗證請求**（避免將疑似金鑰外傳，違反 AGENTS.md 規則 7）。未經人工驗證前，發現的 `secret_live` 一律為 `null`（未知，不是 `false`）；人工核對（可引用 GitHub Secret Scanning 合作夥伴驗證結果或內部撤銷紀錄作為 `advisory` 證據）後，於 `rulings/<finding_id>.yaml` 設 `decision: confirm` 與 `secret_live: true`（升為正式 P0、E3）或 `secret_live: false`（已撤銷／無效，不列為 P0），由 `scripts/ruling.py apply` 寫回發現。

**支援範圍**：gitleaks 比對文字樣式，不分程式語言；`.env` 防護看檔名與 Git 追蹤狀態。

## 工具與設定檔

| 工具 | 用途 | 設定 |
|---|---|---|
| gitleaks（github.com/gitleaks/gitleaks） | 歷史 / 暫存區 / 範圍掃描；SARIF | `config/gitleaks.toml` |
| pre-commit | 本機 hook | `.pre-commit-config.yaml` |
| `scripts/g2_secrets.py` | 本機 / harness：gitleaks 全歷史 + `.env` 防護 → G2 gate JSON；`--target` 掃其他專案 | `config/gitleaks.toml` |
| Semgrep | PR diff 第二道 | `vibesec.g2.hardcoded-llm-key` |
| trivy `--scanners secret`（可選） | 容器層 / 建置產物中的祕密 | 規劃項目；目前 G1 job 的 trivy fs 結果不進 G2 gate |
| git filter-repo / BFG Repo-Cleaner | 事故後清歷史 | 見 SOP |

## 阻擋政策

CI 的閘門狀態由 `pr-gates.yml` summary job 以 `scripts/sarif_gate.py` 從gitleaks SARIF 與 `.env` 檢查結果推導（gate JSON，`schemas/gate-result.schema.json`）：外部工具規則經 `config/catalogs/cwe-map.yaml` 的 `implemented_by` 對回 vibesec 規則，tier 依 `config/policy/blocking-policy.yaml`（含 `tier_overrides` 與未過期的 `exceptions`；PR 是 diff 範圍，只掃本次的 commit，所以路徑型例外不套用，nightly 的全歷史以 `--scope full` 判定才套用，見 docs/10、#163）；有 blocking → `fail`；任一工具輸出缺席或無法解析 → `incomplete`；其餘 → `pass`。enforce 模式下 incomplete 是否擋 merge 依政策的 `incomplete_gate_is_blocking_in_enforce`。

| 規則 | 層級 | CWE | 備註 |
|---|---|---|---|
| `gitleaks:*`（任何命中）→ `vibesec.g2.hardcoded-secret` | blocking | CWE-798 | 誤報只能透過 `config/gitleaks.toml` allowlist 或 `.gitleaksignore`（需附指紋與理由）處理 |
| `vibesec.g2.hardcoded-llm-key` | blocking | CWE-798 | — |
| `vibesec.g2.env-not-ignored` | advisory | CWE-538 | `.gitignore` 未忽略 `.env` |
| `vibesec.g2.env-committed` | advisory（未列入政策，default_tier） | CWE-538 | `.env` 已被 git 追蹤；事故 SOP |
| 命中且為正式環境有效高權限祕密 | **P0** | — | 立即事故處理（`scoring.priority_sla_days.P0: 0`） |
| gitleaks 缺席 / 逾時 | `incomplete` | — | 不得 pass |

## 事故 SOP（命中時）

順序不可顛倒：**先撤銷，再清歷史**。清歷史不會讓已被複製的金鑰失效。

1. **撤銷（Revoke）**：到服務商後台立即撤銷該金鑰（OpenAI / Anthropic / Supabase / AWS IAM…）。確認相關服務改用新金鑰前，寧可短暫中斷。
2. **輪替（Rotate）**：產生新金鑰，放入祕密管理（GitHub Environments secrets、Vault、雲端 Secret Manager），程式改以環境變數讀取；確認 CI 與正式環境皆更新。
3. **稽核**：查服務商用量 / 稽核日誌，確認撤銷前是否被濫用；Supabase service_role 外洩時另查資料庫存取日誌（可能的 RLS 繞過）。
4. **清歷史**：
   ```bash
   # 方式 A：git filter-repo（建議）。先以 pip 安裝 PyPI 上的 git-filter-repo 套件；這裡刻意不寫成可執行指令：
   # 本檔也在 G1 規則檔掃描範圍（**/*.md），寫成指令會被當真去查 registry
   git filter-repo --invert-paths --path .env                     # 移除檔案
   printf 'sk-ant-api03-REDACTED==>***REMOVED***\n' > /tmp/replacements.txt
   git filter-repo --replace-text /tmp/replacements.txt           # 置換字串
   # 方式 B：BFG
   bfg --replace-text /tmp/replacements.txt --no-blob-protection .
   git reflog expire --expire=now --all && git gc --prune=now --aggressive
   git push --force --all && git push --force --tags
   ```
   通知所有協作者重新 clone；處理 fork、CI 快取、artifact、IDE / 搜尋索引。
5. **驗證**：照上方第 4) 段重跑全歷史 `gitleaks git`，確認指紋不再出現；finding `retest_result: fixed`，`validation_status: confirmed`，記錄撤銷時間與新金鑰指紋（遮罩）。
6. **根因**：若來源是 AI 生成的 prompt 模板或範例檔，補 G4 審查項與 `.gitignore` 範本；若是 `.env`，確認 `.env` 檢查為何沒擋到（通常是 hook 未安裝）。

## 對應控制（ASVS、CWE、LLM Top 10、MAESTRO）

| 類型 | ID |
|---|---|
| ASVS 5.0（節層級，自編；V13 為 vibesec-extension，對應舊版 V13.3 祕密管理語意，正文可寫「組態／祕密管理章節」） | `ASVS5-V13.3` |
| CWE | `CWE-798`、`CWE-538` |
| LLM Top 10 2025 | `LLM02:2025` Sensitive Information Disclosure、`LLM07:2025` System Prompt Leakage（金鑰寫在 prompt） |
| MAESTRO | `MAESTRO-L3` Agent Frameworks（System Prompt 寫死金鑰） |

## 驗證方式

1. **正例**：fixture 含 `sk-ant-api03-` + 95 字元隨機 → gitleaks 與 Semgrep 皆命中；含 `[0-9a-f]{32}.[A-Za-z0-9]{16}` → GLM 規則命中。
2. **反例**：`sk-ant-api03-EXAMPLE…`、`${OPENAI_API_KEY}`、`{{ env.OPENAI_API_KEY }}`、`sha256:<64hex>` → 不命中。
3. **`.env` 檢查**：fixture repo 的 `.gitignore` 沒有 `.env` → `vibesec.g2.env-not-ignored`；追蹤 `.env`（即使 `.gitignore` 有規則）→ `vibesec.g2.env-committed`；`.env` 在 `.gitignore` 且未追蹤 → pass；不是 git repo → incomplete（`scripts/env_guard.py`、`scripts/g2_secrets.py`、`scripts/sarif_gate.py` 的 selftest）。
4. **歷史穿透**：在 fixture 中提交金鑰後再提交刪除，工作樹乾淨 → 全歷史掃描仍命中（證明夜間全歷史掃描有效）。PR Gates 只掃 PR 範圍的 commit，這類舊金鑰由夜間 `g2-history` 抓到。
5. **遮罩**：SARIF 與 findings.json 中不得出現完整金鑰（grep 檢查 `sk-[A-Za-z0-9]{32,}` 無結果）。
6. **hook 存在**：`git config core.hooksPath` 或 `.git/hooks/pre-commit` 含 gitleaks；CI 另驗，開發者繞過本機 hook 仍會被 CI 擋。
7. **SOP 演練**：每季一次假金鑰演練，量測從命中到撤銷的時間（目標 < 1 小時）。
