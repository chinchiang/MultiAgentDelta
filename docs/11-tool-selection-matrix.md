# 11. 工具選型矩陣（SAST / SCA / Secrets / DAST / AI 紅隊）

Vibe Coding 產生的程式碼有兩個傳統工具難以覆蓋的面向：AI 把資料來源（Source）與危險匯點（Sink）拆散於多檔，以及自然語言介面上的 Prompt Injection 與 Agent 工具調用邏輯。因此工具鏈必須同時具備**跨檔跨函式污點分析**與**幻覺套件（Slopsquatting）防衛**，並在傳統 SAST/DAST 之外加上專屬 AI 紅隊層。

本框架不要求所有專案採用相同成本的工具；依 `vibesec.yaml` 的 `risk_tier`（ASVS 5.0 的 L1/L2/L3）分級投入。

## 一、SAST（靜態程式碼分析）

| 工具 | 檢測機制 | 速度 | 跨檔跨函式污點分析 | 定位 | 版本／查證日 | 來源 |
|---|---|---|---|---|---|---|
| **Semgrep** | Pattern / AST / Taint | 極快 | ⚠️ CE 版單檔單函式；Pro 版支援 | PR 階段首選，CI 整合佳（見 `config/semgrep/vibesec-rules.yaml`） | 1.190.0／2026-12-24 | [semgrep/semgrep](https://github.com/semgrep/semgrep) |
| **CodeQL** | 語意化資料流查詢 | 較慢 | 強（深度追蹤） | GitHub Code scanning default setup（PR、push 到 main、每週排程），GitHub 原生整合 | CLI 2.27.7／2026-12-24 | [github/codeql-cli-binaries](https://github.com/github/codeql-cli-binaries) |
| **SonarQube** | 規則 + AI Code Assurance | 中等 | 中等 | 品質閘門控管，專為 AI 程式碼設計的閘門 | 版本未取得／2026-12-24 | [Sonar 文件](https://docs.sonarsource.com/sonarqube-server/quality-standards-administration/ai-code-assurance)（搜尋結果，未開啟頁面） |
| **Snyk Code** | ML + 符號分析 | 快 | 支援 | 開發者體驗佳、IDE 整合、自動修補建議（商用） | Snyk CLI 1.1310.0／2026-12-24 | [npm snyk](https://www.npmjs.com/package/snyk)（CLI；產品頁未查證：本環境無法開啟 snyk.io） |

選型：PR 階段 Semgrep <5 分鐘快速攔截；CodeQL（default setup）做全庫深度掃描。

## 二、SCA（軟體成分與幻覺套件）

| 工具 | SBOM | 掃描範圍 | 授權 | 定位 | 版本／查證日 | 來源 |
|---|---|---|---|---|---|---|
| **Trivy** | CycloneDX / SPDX | 漏洞 + 祕密 + IaC + K8s | Apache-2.0 | 覆蓋最廣的預設首選；選型需要另行評估供應鏈風險（見表下註） | 0.77.0／2026-12-24 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) |
| **Grype / Syft** | 原生 SBOM-first | 漏洞（Syft 生成 SBOM） | Apache-2.0 | SBOM 合規與 air-gapped 環境 | Grype 0.124.0、Syft 1.58.0／2026-12-24 | [anchore/grype](https://github.com/anchore/grype)、[anchore/syft](https://github.com/anchore/syft) |
| **Socket / DevSentinel** | — | 行為分析 / 惡意套件 / Slopsquatting | 商業 / 免費層 | 安裝前驗證存在性、下載量、冷卻期 | Socket CLI 1.26.0／2026-12-24；DevSentinel 未查證 | [SocketDev/socket-cli](https://github.com/SocketDev/socket-cli)；DevSentinel 未查證：PyPI 無此套件、npm devsentinel 是不相關的程式碼審查工具、網頁搜尋無符合者 |
| **SlopCheck / SlopScan** | — | Markdown、`.cursorrules`、`AGENTS.md` | 開源 / API | Agent 規則檔中捏造套件名 | SlopCheck npm 0.2.0／2026-12-24；SlopScan 未查證 | [npm slopcheck](https://www.npmjs.com/package/slopcheck)（另有同名不同作者的 [PyPI slopcheck](https://pypi.org/project/slopcheck/)）；SlopScan 未查證：[PyPI slopscan](https://pypi.org/project/slopscan/) 是 AI 產生碼的弱點掃描器，用途不符；另只找到 dev.to 介紹文 |

Trivy 生態系曾遭供應鏈入侵（CVE-2026-33634，見 `config/catalogs/cve-references.yaml`）。本 repo 的 `pr-gates.yml` 以完整 commit SHA 釘住 `aquasecurity/trivy-action` v0.36.0（v0.0.1–v0.34.2 受影響），因為版本 tag 可以被 force-push 改指到惡意程式，SHA 不會。其他工具的版本與雜湊釘選見 #330。

G1 的四層快篩（存在性、相似度、安裝 Hook、冷卻期）以 Python 實作於 `scripts/g1_screen.py`（命令列入口 `scripts/g1_slopcheck.py`），由 `pr-gates.yml` 呼叫，再接 Syft + Grype/Trivy 做 SBOM 與 CVE。詳見 `docs/02-g1-supply-chain.md`。

## 三、Secrets

**Gitleaks**（開源標準）：正則 + Shannon 熵值，掃全 Git 歷史，支援 `gitleaks protect --staged` pre-commit 與 CI Push Protection。設定見 `config/gitleaks.toml`。上游最新版 8.30.1（查證日 2026-12-24，來源 [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)）；CI 實際使用的版本以 workflow 的釘選為準。

## 四、DAST / API 模糊測試

| 工具 | 方法 | 優勢 | 邊界 | 版本／查證日 | 來源 |
|---|---|---|---|---|---|
| **OWASP ZAP** | Spider / Active / API Scan | 免費、CI Docker Action、URL 覆蓋高 | 不涵蓋 Prompt Injection 與 Agent 邏輯 | 2.17.1／2026-12-24 | [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy) |
| **Burp Suite Pro** | 互動式 Proxy | 業界標準，Autorize / AuthMatrix 精準實測 BOLA/IDOR | 需結合手動與 Token 替換 | 版本未取得／2026-12-24 | [PortSwigger](https://portswigger.net/burp/pro)（搜尋結果，未開啟頁面）；擴充 [Quitten/Autorize](https://github.com/Quitten/Autorize)、[SecurityInnovation/AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix) |
| **Nuclei** | YAML 範本 | 極快，比對已知 CVE 與除錯資訊暴露 | 無法測複雜業務邏輯與 LLM 鏈路 | 3.11.1／2026-12-24 | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) |
| **API Harvester / Schemathesis** | OpenAPI 屬性測試 | 依 schema 自動推演 BOLA、Rate Limit、參數 fuzzing | 依賴完整正確的 API 規格 | Schemathesis 4.36.5／2026-12-24；API Harvester 未查證 | [PyPI schemathesis](https://pypi.org/project/schemathesis/)；API Harvester 未查證：PyPI、npm 無此套件，網頁搜尋無符合者 |

## 五、AI / Agent 紅隊

| 工具 | 開發者 / 授權 | 功能 | 場景 | 版本／查證日 | 來源 |
|---|---|---|---|---|---|
| **garak** | NVIDIA / Apache-2.0 | 「LLM 界的 Nmap」：幻覺、資料洩漏、Direct Injection、Jailbreak 批次探測 | 上線前自動化掃描 | 0.18.0／2026-12-24 | [PyPI garak](https://pypi.org/project/garak/) |
| **PyRIT** | Microsoft / MIT | 編排式紅隊，自動生成多輪攻擊與對抗 Payload | 複雜 Multi-Agent 與企業紅隊 | 1.2.1／2026-12-24 | [PyPI pyrit](https://pypi.org/project/pyrit/)（原 `Azure/PyRIT` repo 已封存，改至 microsoft/PyRIT） |
| **promptfoo** | Open Source / MIT | 宣告式評測、CI 整合、對照 OWASP LLM Top 10 | 嵌入 CI 的常態紅隊（見 `config/promptfoo/`） | 0.128.0／2026-12-24 | [npm promptfoo](https://www.npmjs.com/package/promptfoo) |
| **NeMo Guardrails / Llama Guard** | NVIDIA / Meta | 運行期語意防火牆、輸入/輸出攔截、PII 遮罩 | 運行期防護（非測試工具，無數學保證） | NeMo Guardrails 0.25.0；Llama Guard 4／2026-12-24 | [PyPI nemoguardrails](https://pypi.org/project/nemoguardrails/)；[Meta 模型卡](https://developer.meta.com/ai/docs/model-cards-and-prompt-formats/llama-guard-4/)（搜尋結果，未開啟頁面） |

## 六、依 ASVS 風險分級的工具鏈組合

```
                    [ 系統風險分級審查 (G0) ]
     ┌───────────────────────┼───────────────────────┐
【低風險 L1】            【中風險 L2】            【高風險 L3】
純內部 / 無個資 / 無 LLM   對外 / 一般業務 / 含 LLM   對外＋個資＋高權限 Agent
 • Semgrep CE            • Semgrep Pro / CodeQL   • Checkmarx / Snyk Code
 • Trivy + Gitleaks      • Socket / DevSentinel   • SonarQube AI Code Assurance
 • OWASP ZAP (+Nuclei)   • Trivy + Burp Suite Pro • 商用 DAST + 委外滲透測試
 • garak / promptfoo     • PyRIT + promptfoo      • 商用 AI 紅隊平台 + 沙箱隔離 + HITL
 （重點 G1、G2；閘門不因 L1 跳過，G1、G2 以外的規則降為 advisory；下列 ZAP／garak／promptfoo 為自願加碼）  （六閘門全開）  （六閘門深度加倍、對齊 EU CRA / ISO 27001）
```

- **L1**：全開源、零授權費；跨檔污點較弱、需自行整合 SARIF。
- **L2**：補齊跨檔污點與幻覺套件攔截，具標準 CI 阻擋。
- **L3**：完整法規合規（EU CRA / ISO 27001）、企業面板；Agent 架構必須硬性沙箱與 Human-in-the-Loop。

上圖另提到的商用工具：

| 工具 | 版本／查證日 | 來源 |
|---|---|---|
| **Checkmarx** | 版本未取得／2026-12-24 | [checkmarx.com](https://checkmarx.com/)（搜尋結果，未開啟頁面） |

> 資源配置原則：昂貴的商業授權與資深審查人力，應精準投放於涉及隱私與具對外連能力的高風險（ASVS L3）應用。
