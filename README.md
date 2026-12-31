# VibeSec — Vibe Coding 六道資安閘門（G0–G6）測試框架

> 為 Vibe Coding（開發者依賴 AI 產生程式碼並「全部接受」）建立一套**嵌入 CI/CD、不可繞過、白箱＋黑箱＋AI 紅隊**的常態化資安測試管線，並由一個 **harness agent** 把整個流程包起來：執行閘門、彙整發現、多模型審查、證據分級、評分、產出報告。

本 repo 這一版交付的是**框架文件、可直接使用的設定檔、GitHub Actions 工作流、harness agent 的 skill/agent 定義與一個刻意有漏洞的靶場**。確定性判定由 `scripts/` 下的閘門腳本與工作流執行（本機 harness 與 CI 共用同一份程式碼與政策），LLM 審查由 skill 驅動的 agent 執行，裁決一律交人。

## 為什麼需要六道閘門

AI 生成程式碼有四大典型病徵：**幻覺套件（Slopsquatting）**、**硬編碼金鑰**、**靜態注入漏洞（SQLi / XSS / Command）**、**前端防禦假象（BOLA / IDOR）**。Vibe Coding 把「人類撰寫、同儕審查、測試」三道把關壓縮成只剩「測試」，所以測試必須變成 CI/CD 中不可繞過的閘門。

```
[ G0 威脅建模 ] (設計期前置：STRIDE / LINDDUN / MAESTRO，致命三要素檢驗，L1/L2/L3 分級)
       │
       ▼ (每次 Commit / PR —— 白箱，由內而外)
┌────────────────────────────────────────────────────────┐
│ G1 相依性與供應鏈   SCA / Slopsquatting 四層防禦 / SBOM │
│ G2 機密與金鑰       Gitleaks 全歷史 / Push Protection   │
│ G3 SAST 與 IaC      跨檔污點分析 / IMDSv2 / CORS        │
│ G4 架構與存取控制   BOLA / RLS / Agent Tool 權限 / HITL │
└────────────────────────────────────────────────────────┘
       │
       ▼ (部署至 Staging / 上線前 —— 黑箱，由外而內)
┌────────────────────────────────────────────────────────┐
│ G5 DAST 與 API      雙帳號 BOLA 實測 / JWT / SSRF / 設定外溢 │
│ G6 LLM / Agent 紅隊 Prompt Injection / 二次 XSS / Denial of Wallet │
└────────────────────────────────────────────────────────┘
       │
       ▼
[ harness agent ] 彙整 → 多模型審查 → E0–E3 證據分級 → CVSS/EPSS/KEV → P0–P3 → SARIF + findings.json + risk_register.json + summary.md
```

## 系統架構與流程（Architecture Overview）

### 整體架構

四個執行入口（本機 pre-commit、`/vibesec-harness`、三條 CI 工作流、審查紀錄信任檢查）共用同一套設定與判定程式。另有 `pr-base-changed.yml`：PR 的目標分支改變時，標示 pr-gates 結果作廢；它不讀 repo 內的設定，也不執行 repo 內的程式（#368）。tier 一律由 `scripts/vibesec_policy.py` 從 blocking policy 計算，各閘門腳本不自行寫死。

```mermaid
flowchart TB
  subgraph SOT["設定與規格（單一真實來源）"]
    direction LR
    CFG["vibesec.yaml<br/>mode: enforce · risk_tier: L3<br/>G0–G6 皆 enabled"]
    POL["config/policy/blocking-policy.yaml<br/>→ scripts/vibesec_policy.py（tier 唯一來源）"]
    CAT["config/catalogs/<br/>ASVS · CWE · LLM Top 10 · MAESTRO · CVE · 14 審查領域"]
    PRV["config/providers.yaml<br/>family · allowed_data_classes"]
    SCH["schemas/*.schema.json"]
    TM["docs/threat-model.yaml（G0 輸入）"]
  end

  subgraph LOCAL["開發者本機"]
    PC["pre-commit<br/>gitleaks protect · semgrep<br/>g1_slopcheck --staged · env_guard"]
    subgraph HARN["Claude Code：/vibesec-harness skill"]
      HG["閘門腳本<br/>g1_slopcheck · g1_sbom · grype/trivy<br/>g2_secrets · g3_sast · g4_access<br/>g5_zap · api-probes · promptfoo/garak → g6_gate<br/>g6_cost_probe · g6_observe · g0_threat_model<br/>g4_static（經 g4_access 呼叫）"]
      HR["多模型審查<br/>4 個 reviewer sub-agents（anthropic）<br/>review_packet → review_provider（第二 family）"]
      HS["彙整與評分<br/>gate_verdict → enrich_cve → build_reports<br/>E0–E3 · P0–P3 · cvss.py · CVSS v4 / EPSS / KEV 分欄 · 14 領域覆蓋率"]
    end
  end

  subgraph GHA["GitHub Actions"]
    PRG["pr-gates.yml（每個 PR，diff-aware）<br/>G1 → G2 → G3 SAST ∥ G3 IaC；G4 接在 G3 SAST 之後<br/>＋ repo-validate（validate.py）＋ repo-validate-trusted ＋ summary 彙整"]
    RRT["review-record-trust.yml<br/>外部 G4 紀錄與人工裁決不得自證"]
    G4R["g4-review-rerun.yml（pull_request_review）<br/>approve／dismiss 後重判 G4 審查紀錄（#363）"]
    NF["nightly-full.yml（每日）<br/>Semgrep 全量 · G2 全 Git 歷史（gitleaks）<br/>G1 全量：SBOM/Grype/Trivy/KEV/維護度/provenance<br/>G3 IaC 全量與 G3 全量判定 · G4 靜態檢查全量<br/>enrich_cve + build_reports 夜間報告彙整 · evals（vs baseline）"]
    SB["staging-blackbox.yml（部署後 workflow_call 閘門／每週例行複測）<br/>G5：ZAP（replacer 認證）+ api-probes（BOLA、JWT、SSRF、SPA catch-all、rate_limit_llm…）<br/>G6：promptfoo eval/redteam + garak + 成本／迴圈探針 + 觀測層／副作用實證 → g6_gate"]
  end

  PBC["pr-base-changed.yml（不讀 repo）<br/>PR 的目標分支改變 → pr-gates 結果作廢、須重跑"]

  TARGET["已授權測試目標<br/>vars.VIBESEC_TARGET_URL ∈ config/targets.yaml 允許清單（scripts/target_guard.py）<br/>未設定 → examples/vulnapp 靶場"]

  subgraph OUT["輸出"]
    REP["reports/（不入版控）<br/>vibesec.sarif · findings.json · risk_register.json<br/>gates/G*.json · g4-review.yaml · summary.md"]
    CS["GitHub Code Scanning（SARIF 2.1.0）"]
    ISS["追蹤 issue（nightly / staging 失敗通知）"]
  end

  subgraph HUMAN["人工迴圈（CODEOWNERS 審核）"]
    RV["reviews/g4/{commit}.yaml<br/>reviews/g4/external/{commit}.yaml"]
    RU["rulings/{finding_id}.yaml<br/>（scripts/ruling.py）"]
  end

  SOT -.-> PC & HARN & GHA
  HG --> HR --> HS --> REP
  SB --> TARGET
  HG -. "G5/G6 只打授權目標" .-> TARGET
  PRG & NF & SB --> CS
  NF & SB --> ISS
  REP -- "g4-review.yaml 由人確認後複製提交" --> RV
  REP -- "requires_human 發現" --> RU
  RV & RU -- "g4_review.py gate（以 default branch 的判定程式，取到 _trusted/）" --> PRG & G4R
  RV -- "只檢查 external/" --> RRT
  PBC -. "結果作廢" .-> PRG
```

### harness 執行流程（`/vibesec-harness`）

```mermaid
flowchart LR
  S0["步驟 0<br/>讀 vibesec.yaml / policy<br/>記下缺席工具與環境變數<br/>（不安裝任何東西）"]
  subgraph S1["步驟 1：逐閘門執行"]
    direction TB
    G1["G1 供應鏈（最先）"] --> G2["G2 機密（全歷史）"] --> G3["G3 SAST / IaC"] --> G4["G4 存取控制<br/>靜態檢查 + LLM 審查紀錄"]
    G5["G5 DAST / API"] --> G6["G6 AI 紅隊"]
    G0["G0 威脅建模"]
  end
  subgraph S2["步驟 2：多模型審查"]
    direction TB
    R1["Round 1 獨立審查<br/>architecture · appsec<br/>identity-authz · supplychain-cicd"]
    R1 -- "分歧 / uncertain" --> R23["Round 2–3 交叉質疑"]
    R23 -- "仍分歧" --> HU["requires_human: true<br/>保留 minority，不多數決"]
    FAM["高風險控制需第二個 family<br/>否則 pending / incomplete"]
  end
  S3["步驟 3<br/>finding 組裝與評分<br/>schema 驗證"]
  S4["步驟 4<br/>寫 reports/"]
  S5["步驟 5：exit code<br/>shadow → 0（照常記錄）<br/>enforce → 1 blocking · 2 不知道（預設 G1/G2 未完成等，docs/08 §8）"]
  S0 --> S1 --> S2 --> S3 --> S4 --> S5
```

閘門狀態為 `pass` / `fail` / `incomplete` / `pending` / `not_applicable`（`schemas/gate-result.schema.json`）：工具缺席、逾時、缺金鑰、資料分級不允許送出 → `incomplete` 或 `pending`，絕不視為通過。`mode: shadow` 與 `enforce` 執行完全相同的閘門與審查，差別只在 exit code（docs/08 §5）。schema 另有舊值 `untested`：閘門程式不會輸出，舊資料中的 `untested` 由 `scripts/gate_verdict.py` 視為 `incomplete`。

## 快速上手

### 環境需求與本機工具（#559）

- **作業系統**：支援 Linux 與 macOS；**Windows 僅支援 WSL 2（Ubuntu／Linux 環境）**，原生 Windows PowerShell／CMD 不在支援範圍（腳本與 hook 依賴 `python3` 與 POSIX bash 語法）。
- **本機工具版本（與 CI workflow 釘選版本同源）**：`/vibesec-harness` 不會自動安裝工具，本機完整執行需預先安裝：
  - 基礎：`python3`（3.11+）、`Node.js`（`24.24.0`）、`git`、`uv`、`docker`（ZAP 用）
  - 掃描工具：`syft`、`grype`、`trivy`、`gitleaks`（`8.28.0`）、`semgrep`、`checkov`、OWASP ZAP（`ghcr.io/zaproxy/zaproxy:stable`）、`promptfoo`（`0.128.0`）、`garak`（`0.17.1` ＋ `torch` `2.14.0` CPU）
- **地端敏感資料雙 family 前提**：若專案為 `confidential`／`pii`，在地端達成高風險雙 family 審查須部署**兩種不同 family 的地端／內網模型**（例如 `intranet-glm` ＋ `intranet-deepseek`），並於不入版控的 config/providers.local.yaml 啟用。

### 導入步驟

1. **執行自舉腳本（去專案化複製）**：使用 `scripts/bootstrap_project.py` 將工作流、`.github/actions/`、`.github/scripts/`、`.github/CODEOWNERS`、`scripts/`、`schemas/`、`config/`、`docs/templates/`、`tests/`、`requirements-*.txt`、`.semgrepignore`、`.pre-commit-config.yaml` 複製到目標專案，並自動將 `vibesec.yaml` 設為 `mode: shadow`、清空本 repo 專屬的 `blocking-policy.yaml` 例外、產生初始 `docs/threat-model.yaml`：
   ```bash
   python3 scripts/bootstrap_project.py --dest /path/to/your-repo --project-name your-app --owner appsec-team --risk-tier L2
   ```
2. **建立受信任樹基準（首次導入自舉，必做）**：因 `.github/actions/vibesec-trusted` 一律從 **default branch（`main`）** 取出 `_trusted/scripts/` 與設定，第一個引入工作流的 PR 時 `main` 尚未有這些檔案會直接失敗。**請先將步驟 1 的導入 commit 直接推送或合併至目標專案的 `main` 建立 `_trusted/` 基準**，後續 PR 的 `pr-gates.yml` 即可正常執行。單人維護專案可於 repo Actions variables 設定 `VIBESEC_SINGLE_MAINTAINER=true`（將「非 PR 作者核准」降為警告）。
3. 填寫 `docs/threat-model.yaml`（G0）確認 `risk_tier`（L1 / L2 / L3）；在 repo 的 Actions variables 設定已授權測試目標 `VIBESEC_TARGET_URL`（未設定則只打內建靶場），並在 `config/target-profiles.yaml` 新增該目標的受測服務宣告（含 G6 `data_class` 與 G5 `auth`），目標不是本機靶場時另以獨立 PR 把網域加進 `config/targets.yaml`（AGENTS.md 規則 8）；在 secrets 設定登入憑證／token 與模型金鑰（見 `config/providers.yaml`）。
4. 在 Claude Code 中執行 `/vibesec-harness`：步驟 0 會先執行 `scripts/harness_data_guard.py` 檢核專案資料分級與主 agent（orchestrator）是否符合規則 7（#542；`confidential`／`pii` 或無威脅模型之專案不得由雲端主 agent 執行，會記 `incomplete` 並指引改走 CI／純 CLI 或地端 orchestrator），通過後依 `vibesec.yaml` 執行閘門、呼叫四個 reviewer sub-agent，並把報告寫到 `reports/`。
5. 試點期維持 `mode: shadow`（只報告）。改 `mode: enforce` 前要做到三件事：啟用 branch protection 的 required status checks（#315；沒有它，只改 `mode` 會讓 job 變紅，但不擋合併）、完成 docs/08 §5.1 的觀察期、以獨立 PR 由人切換。
6. 要驗證黑箱閘門，先啟動靶場：`uv run --project examples/vulnapp uvicorn app.main:app --port 8000`。

## 目錄導覽

| 路徑 | 內容 |
|---|---|
| `vibesec.yaml` | 主設定：模式、風險分級、各閘門參數、審查與評分規則 |
| `GLOSSARY.md` | 領域詞彙（中英） |
| `docs/adr/`、`docs/agents/`、`docs/research/` | 架構決策紀錄、給 AI 協作者的作業規範（含 `AGENTS.md` 英文譯本）、研究筆記 |
| `docs/00-overview.md` | 四大病徵 → G0–G6 映射、雙軌架構、三大工程原則、責任歸屬 |
| `docs/01`–`07` | G0 威脅建模、G1 供應鏈、G2 機密、G3 SAST/IaC、G4 存取控制與 Agent 審查、G5 DAST/API、G6 AI 紅隊 |
| `docs/08-harness-agent.md` | harness 狀態機、閘門順序、模式、exit code、incomplete 語意 |
| `docs/09-multi-model-review.md` | provider 抽象、四個審查角色、輪次規則、少數意見、人工裁決 |
| `docs/10-evidence-scoring-and-findings.md` | E0–E3、validation_status、CVSS v4 / EPSS / KEV、P0–P3 SLA、finding JSON |
| `docs/11-tool-selection-matrix.md` | SAST / SCA / DAST / AI 紅隊工具比較與 L1/L2/L3 組合 |
| `docs/12-pilot-and-evaluation.md` | 四週試點、固定評測案例（數量見 `evals/README.md`）、三組比較、驗收門檻 |
| `docs/13-roadmap-governance-compliance.md` | 12 個月路線圖、ASVS 5.0 / NIST AI RMF / EU CRA / CSL-PIPL 對齊、MAESTRO 對接 |
| `docs/templates/` | G0 威脅模型模板、G0 報告模板、finding 與 risk register 範例、g4-review 與人工裁決範例 |
| `schemas/` | `finding`、`gate-result`、`threat-model`、`g4-review`、`human-ruling`、`target-profile`、`blocking-policy`、`call-record`、`enrichment`、`vibesec` JSON Schema（共 10 份） |
| `config/` | 各工具可直接使用的設定：Semgrep 規則、gitleaks（含審查包用的 `gitleaks-packet.toml`）、Checkov、slopsquat 清單、ZAP、promptfoo、garak、blocking 政策、catalogs、providers、harness 角色提示、授權目標（`targets.yaml`）、受測服務宣告（`target-profiles.yaml`）、G0 範本指紋（`g0/`）、nightly 預期未完成清單（`nightly/`） |
| `.claude/skills/vibesec-harness/` | `/vibesec-harness` skill：harness agent 的操作流程 |
| `.claude/agents/` | 四個 reviewer sub-agent：architecture、appsec、identity、supplychain |
| `.github/workflows/` | `pr-gates.yml`（G1–G4；只有 Semgrep 與 G1 是 diff-aware，其餘掃全樹）、`nightly-full.yml`（全量 + 報告彙整 + evals；CodeQL 由 Code scanning default setup 執行）、`staging-blackbox.yml`（G5 + G6，打已授權目標；未設定則打內建靶場）、`review-record-trust.yml`（外部 G4 紀錄與人工裁決不得自證）、`g4-review-rerun.yml`（PR review approve／dismiss 後重判 G4 審查紀錄，#363）、`pr-base-changed.yml`（PR 的目標分支改變時標示 pr-gates 結果作廢，#368） |
| `examples/vulnapp/` | 刻意有漏洞的 FastAPI 靶場（BOLA、JWT alg:none、SSRF、Prompt Injection、Stored XSS、Denial of Wallet） |
| `evals/` | 評測案例（正例 / 反例、held_out）、baseline 與 fixtures；格式與數量見 `evals/README.md` |
| `scripts/` | 各閘門的判定程式（`g0_*`–`g6_*`）、多模型審查（`review_packet.py`、`review_provider.py`）、人工裁決（`ruling.py`）、評測（`run_evals.py`）、政策查詢（`vibesec_policy.py`）、KEV 取得（`fetch_kev.py`）、目標與環境把關（`target_guard.py`、`env_guard.py`）、SARIF 判定（`sarif_gate.py`）與自我驗證（`validate.py`） |
| `reviews/`、`rulings/` | 人確認後提交的 G4 LLM 審查紀錄與人工裁決（harness、模型、bot 不得寫入） |

## 目錄結構

```text
MultiAgentDelta/
├── AGENTS.md                      # AI 協作者規範（不可違反的規則、命名慣例；唯一來源，只寫正體中文；英文譯本 docs/agents/rules.en.md）
├── CLAUDE.md                      # 只有 @AGENTS.md 一行，讓 Claude Code 載入 AGENTS.md
├── README.md
├── GLOSSARY.md                    # 領域詞彙（中英）
├── .gitleaksignore
├── requirements-{ci,evals,garak}.in/.txt  # CI、評測、garak 的雜湊鎖定相依
├── vibesec.yaml                   # 主設定：mode、risk_tier、G0–G6 參數、審查與評分規則
├── .pre-commit-config.yaml        # 本機：gitleaks / semgrep / g1_slopcheck / env_guard
├── .semgrepignore
├── .claude/
│   ├── settings.json              # Claude Code 權限（危險操作列為 ask；驗證、selftest 與查詢指令列為 allow；沒有 deny）
│   ├── skills/vibesec-harness/
│   │   └── SKILL.md               # /vibesec-harness：步驟 0–5 操作流程
│   └── agents/                    # 4 個 reviewer sub-agents
│       ├── vibesec-architecture.md
│       ├── vibesec-appsec.md
│       ├── vibesec-identity.md
│       └── vibesec-supplychain.md
├── .github/
│   ├── CODEOWNERS                 # reviews/、rulings/、政策檔需指定審核者
│   ├── actions/
│   │   ├── vibesec-trusted/       # composite action：取出 default branch 的判定程式與設定到 _trusted/
│   │   └── vibesec-pip-install/   # composite action：以 requirements-*.txt 安裝釘選相依（強制 SHA-256）
│   ├── dependabot.yml
│   ├── scripts/                   # 失敗通知開 issue（nightly-issue.js、staging-issue.js + 測試）
│   └── workflows/
│       ├── pr-gates.yml           # PR：G1 → G2 → G3（SAST ∥ IaC）；G4 接 SAST 後；repo-validate（含受信任版）、summary
│       ├── nightly-full.yml       # 每日：Semgrep 全量、G1 全量／attest、G2 全歷史、G3 IaC 全量與 G3 全量判定、G4 靜態全量、evals、notify
│       ├── staging-blackbox.yml   # 上線前 workflow_call 閘門／每週例行複測：G5 DAST/API + G6 AI 紅隊、notify
│       ├── pr-base-changed.yml    # PR 的目標分支改變時標示 pr-gates 結果作廢、須重跑（#368）
│       ├── g4-review-rerun.yml    # PR review approve／dismiss 後重判 G4 審查紀錄（#363）
│       └── review-record-trust.yml# 外部 G4 紀錄須由非作者 approve
├── config/
│   ├── catalogs/                  # ID 唯一來源：ASVS 5.0、CWE 對應、LLM Top 10 2025、MAESTRO、CVE 參考（cve-references.yaml）、14 審查領域（review-domains.yaml）
│   ├── policy/blocking-policy.yaml# blocking 清單、tier_overrides、exceptions（人類獨立 PR 才能改）
│   ├── providers.yaml             # 模型 provider：family、allowed_data_classes、金鑰環境變數
│   ├── targets.yaml               # G5/G6 授權目標允許清單（預設只允許本機靶場；AGENTS.md 規則 8）
│   ├── target-profiles.yaml       # 受測服務宣告（G5、G6 共用）：各目標的資源、受保護路徑、「不適用」與 LLM 聊天端點（ADR 0005）
│   ├── harness/                   # harness 系統提示與 4 個角色 prompt（sub-agent 與外部 provider 共用）
│   ├── slopsquat/                 # G1：allowlist、blacklist、冷卻期、popular npm/PyPI 清單
│   ├── gitleaks.toml              # G2
│   ├── gitleaks-packet.toml       # 審查包遮罩用
│   ├── g0/                        # G0 範本指紋
│   ├── nightly/                   # nightly 預期的未完成原因
│   ├── semgrep/vibesec-rules.yaml # G3 自訂規則
│   ├── checkov/                   # G3 IaC：設定與自訂檢查（IMDSv2、CORS 萬用字元）
│   ├── zap/                       # G5：API scan 設定（api-scan.conf）
│   ├── promptfoo/                 # G6：決定性測試與 redteam 設定
│   └── garak/                     # G6：探針設定
├── scripts/
│   ├── vibesec_policy.py          # tier 唯一計算來源
│   ├── g0_threat_model.py         # G0：schema、致命三要素、risk_tier 推導
│   ├── g0_trifecta.py
│   ├── g1_slopcheck.py            # G1：四層快篩薄命令列入口（唯一有副作用之處）
│   ├── g1_manifests.py            # G1：清單與鎖定檔的分類與解析（快篩與 SBOM 共用）
│   ├── https_only.py              # G1：只走 HTTPS 的 GET JSON、暫時性錯誤重試（傳輸層）
│   ├── g1_registry.py             # G1：套件登錄庫接縫（npm／PyPI 查詢，三態結果，生產與替身轉接器）
│   ├── g1_git.py                  # G1：Git 接縫（暫存區、追蹤檔、ref 上的內容）與 HEAD 的 commit
│   ├── g1_screen.py               # G1：快篩深模組（Request、Env、resolve_scope、screen、Outcome 與四個純檢視）
│   ├── g1_sbom.py                 # G1：CycloneDX SBOM 產生、可重現性與完整性
│   ├── fetch_kev.py               # G1：取得 CISA KEV feed（官網 → cisagov 鏡像 → 快取）
│   ├── g1_kev.py                  # G1：Grype 結果 × CISA KEV
│   ├── g1_maintenance.py          # G1：deps.dev 維護度 / deprecated
│   ├── g1_provenance.py           # G1：SBOM 的 SLSA provenance 驗證
│   ├── g2_secrets.py              # G2：gitleaks 全歷史 + .env 防護
│   ├── env_guard.py
│   ├── g3_sast.py                 # G3：semgrep + checkov + trivy config
│   ├── sarif_gate.py              # SARIF → gate JSON（G2、G3 共用）
│   ├── g4_access.py               # G4：本機／harness 版閘門（靜態檢查 + LLM 審查紀錄）
│   ├── g4_static.py               # G4：靜態檢查（CI 與本機同一支）
│   ├── g4_mcp.py                  # G4：MCP resource indicator 檢查
│   ├── agent_signals.py           # agent 訊號的偵測樣式（工具註冊、MCP；G4 共用）
│   ├── g4_review.py               # G4：紀錄驗證、閘門推導、外部紀錄信任檢查
│   ├── review_risk.py             # 多模型審查的高風險分類（blocking、Authorization、發布信任；G4、priority、build_reports 共用）
│   ├── review_domains.py          # 14 審查領域目錄與覆蓋率統計（#351）
│   ├── vibesec_signing.py         # 呼叫紀錄 OpenSSH 簽章與驗證（#321）
│   ├── cvss.py                    # 純 stdlib CVSS v4.0／v3.1 Base 計算器（#474）
│   ├── enrich_cve.py              # EPSS／KEV 富化（#348）
│   ├── nightly_g1_gate.py         # nightly G1 閘門整合
│   ├── g5_zap.py                  # G5：ZAP 警示 → 覆蓋與 SARIF（併入 api-probes）
│   ├── g6_gate.py                 # G6：promptfoo / garak / 成本探針結果彙整
│   ├── g6_cost_probe.py           # G6：成本面（Denial of Wallet）探針，只記狀態碼與耗時
│   ├── target_guard.py            # G5/G6：攻擊性探針只對 config/targets.yaml 允許的目標執行
│   ├── review_packet.py           # 審查包：附上受測程式碼（祕密遮罩、大小上限）
│   ├── review_provider.py         # 呼叫第二個 family 的模型（資料分級把關）
│   ├── ruling.py                  # 人工裁決：request / check / apply
│   ├── run_evals.py               # 評測：召回率 / 精確率，對照 baseline
│   ├── gate_result.py             # 閘門結果與 finding 的唯一寫法
│   ├── gate_verdict.py            # 閘門判定與 exit code（全 repo 唯一一份規則）
│   ├── build_reports.py           # 報告彙整：findings.json、risk_register.json、vibesec.sarif、summary.md
│   ├── priority.py                # P0–P3 與 due_date 查表
│   ├── sarif_redact.py            # SARIF 祕密遮罩
│   ├── sarif_notifications.py     # 工具沒跑完的通知
│   ├── nightly_expected.py        # nightly 預期外的未完成原因
│   ├── artifact_guard.py          # 同名 artifact 檢查
│   ├── vibesec_mode.py            # mode 解析
│   ├── vibesec_config.py          # vibesec.yaml 鍵登記檢查
│   ├── vibesec_providers.py       # provider 送出判斷（規則 7）
│   ├── vibesec_provenance.py      # 審查包來源標記
│   ├── policy_dates.py            # 例外到期日解析
│   ├── cve_catalog.py             # CVE 目錄核對
│   ├── catalog_freshness.py       # 目錄的上游資訊與核對期限
│   ├── semgrep_registry.py        # semgrep registry 規則集下載與雜湊
│   ├── fetch_gitleaks.py          # 取得釘選版本的 gitleaks
│   ├── lockfile_check.py          # PR 版鎖定檔實裝檢查
│   ├── g5_api_probes.py           # G5：雙帳號黑箱探針
│   ├── target_profile.py          # 受測服務宣告 loader
│   ├── g6_promptfoo_config.py     # G6：依宣告產生 promptfoo 設定
│   ├── g6_redteam_provider.py     # G6：redteam 評分 provider 挑選
│   ├── garak_config.py            # G6：依宣告產生 garak 設定
│   ├── egress_proxy.py            # G6：第三方工具的出口代理
│   ├── g6_observe.py              # G6：工具事件與用量觀測
│   ├── llm_observations.py        # G6：觀測正規化
│   ├── high_impact_tools.py       # 高影響工具名稱樣式（G4、G6）
│   ├── compare_evals.py           # 評測逐案比對
│   ├── compare_ci.py              # PR 與基準 PR 的 CI 比對
│   ├── prepare_comparison.py      # 三組比較：盲測輸入
│   ├── compare_reviews.py         # 三組比較：評分
│   ├── ci_validate.py             # 本機重現 repo-validate
│   ├── ci_invariants.py           # CI 接線不變式
│   ├── bilingual.py               # 雙語集合檢查
│   ├── reviewer_prompts.py        # reviewer 角色提示不變條件
│   ├── rule_refs.py               # 規則引用檢查
│   └── validate.py                # 本 repo 自我驗證
├── tests/                         # unittest（validate.py 會執行），涵蓋各閘門判定、CI 接線、審查信任與評測
├── schemas/                       # finding、gate-result、threat-model、g4-review、human-ruling、target-profile、blocking-policy、call-record、enrichment、vibesec
├── docs/
│   ├── 00-overview.md … 13-roadmap-governance-compliance.md
│   ├── adr/ · agents/ · research/
│   ├── threat-model.yaml          # 本 repo 的真實威脅模型（G0 輸入）
│   └── templates/                 # 威脅模型、G0 報告、finding、risk register、g4-review、裁決範例
├── evals/
│   ├── README.md
│   ├── baseline.yaml              # 評測基準線（nightly 對照）
│   ├── split.yaml                 # 案例切分（含 held_out）
│   ├── cases/g0 … g6/             # 正例 / 反例 / incomplete 案例
│   └── fixtures/
├── examples/vulnapp/              # 刻意有漏洞的 FastAPI 靶場（只能打靶場）
│   ├── app/{main.py,llm_stub.py}
│   ├── seed_users.json
│   └── pyproject.toml, uv.lock
├── reviews/g4/                    # 人提交的 G4 審查紀錄：<commit>.yaml、external/<commit>.yaml
├── rulings/                       # 人工裁決：<finding_id>.yaml
└── reports/                       # 執行期產物（.gitignore，不入版控）
    ├── raw/G0 … G6/               # 各工具原生輸出
    ├── gates/G*.json
    ├── vibesec.sarif · findings.json · risk_register.json
    ├── g4-review.yaml
    └── summary.md
```

## 三大落地工程原則

1. **分層阻擋（Blocking vs Advisory）**：高確定性發現（硬編碼金鑰、幻覺或冷卻期未滿套件、未參數化 SQL、JWT alg:none、雙帳號 BOLA 實證、KEV 命中）為 blocking；需人工判斷的架構建議為 advisory。
2. **輸出標準化（SARIF）**：所有工具輸出統一為 SARIF 2.1.0 上傳 GitHub Code Scanning，並對照 CWE；架構類發現進 risk register。
3. **差異感知（Diff-Aware）**：PR 階段 Semgrep 與 G1 只看變更，G3 IaC 與 G4 掃全樹；夜間全量補齊。

## 來源與對齊

OWASP ASVS 5.0.0（L2 預設基線、L3 高價值系統）、OWASP LLM Top 10 2025、CSA MAESTRO 七層威脅模型、NIST AI RMF 1.0、EU CRA、FIRST CVSS v4.0 / EPSS、CISA KEV。
