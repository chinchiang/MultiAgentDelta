# 04 G3 SAST 與 IaC（白箱；每次 PR）

| 項目 | 值 |
|---|---|
| 閘門 ID | `G3` |
| 性質 | 白箱、確定性（規則 + 污點分析）；PR diff-aware < 5 分鐘；夜間全量 |
| 設定 | `vibesec.yaml` → `gates.g3_sast_iac`（`semgrep_rules: [config/semgrep/vibesec-rules.yaml, p/owasp-top-ten, p/security-audit]`、`timeout_seconds: 900`）；工具固定為 semgrep、checkov、trivy config，污點分析由規則自己的 `mode: taint` 決定（以前的 `diff_aware`、`tools`、`semgrep_taint_mode` 沒有讀取者，#386 刪除）；CodeQL 不在此設定，由 repo 的 Code scanning default setup 執行 |
| 規則 / 設定 | `config/semgrep/vibesec-rules.yaml`、`config/checkov/.checkov.yaml`、`config/checkov/custom/imdsv2_required.yaml`、`config/checkov/custom/cors_wildcard.yaml`；`.semgrepignore` 排除 `examples/vulnapp/`、`evals/`（刻意有漏洞的靶場與評測 fixture 不被 G3 掃描） |
| 負責 | DevOps / 平台（CI 整合）、AppSec（規則） |

## 對抗成因

1. **訓練資料偏差**：公開程式碼中字串拼接 SQL / shell / HTML 的範例遠多於參數化寫法，模型因此偏好 `f"SELECT … {name}"`、`os.system("ls " + path)`、`el.innerHTML = reply`。Veracode 量測 AI 生成程式碼對 XSS 的防禦率僅 14%；CWE-79 是 MITRE 2025 CWE Top 25 第 1 名。
2. **上下文破碎**：模型在一個檔案把 `request.args["q"]` 存進物件，在另一個檔案把它拼進 SQL；單檔單函式的檢查看不到這條路徑。更新的來源是 **LLM 輸出**：AI 應用把 `completion.choices[0].message.content` 當可信字串直接丟進 `db.query` 或 DOM，形成「間接注入 → SQLi / XSS」的新路徑（OWASP LLM05 Improper Output Handling）。
3. **IaC 也是 AI 寫的**：Terraform / Dockerfile / K8s manifest 由 AI 產生時常省略 `metadata_options`、用 root 跑容器、CORS 設 `*`，為 SSRF 讀 `169.254.169.254` 鋪路。

## 觸發時機與性質

| 時機 | 範圍 | 工具 | 時間目標 |
|---|---|---|---|
| 每次 PR | 全 repo；semgrep 以 `--baseline-commit` 只報相對 base 新增的發現，Checkov 與 `trivy config` 全量 | Semgrep（taint）、Checkov、`trivy config` | **< 5 分鐘**（超過 → 縮 ruleset，不是關閉） |
| 夜間（`nightly-full.yml`） | 全 repo | Semgrep 全量、Checkov 與 Trivy config（`g3-iac-full`），三者的 SARIF 由 `g3-full` 經 `sarif_gate.py --scope full` 與 `gate_verdict.py` 以 enforce 的規則判定：有 blocking 發現或 SARIF 缺席 → job 轉紅並開追蹤 issue（#582）；G3 因工具通知 incomplete 時，通知另和 `config/nightly/expected-incomplete.yaml` 的已知工具剖析失敗（tool、去掉目錄前綴的規則、檔案）比對，清單外的通知或工具自報失敗 → 轉紅（`scripts/nightly_expected.py`，#597） | 不限 |
| PR、push 到 main、每週排程（Code scanning default setup） | 全 repo | CodeQL（跨檔跨函式；語言 python、actions，query suite default；repo 設定，不在任何 workflow 檔） | 不限 |
| 手動 | 指定目錄 | 同上 | — |

性質：高確定性規則（參數化 SQL、`shell=True`、`alg:none`、IMDSv2）為 blocking；需上下文判斷者（CORS、root user、缺 owner filter）為 advisory。工具缺席 / 逾時 → `incomplete`。

## 核心任務

### 1. 跨檔跨函式污點分析：Source → Sink

| 角色 | 內容（`vibesec-rules.yaml` 的 `pattern-sources` / `pattern-sinks`） |
|---|---|
| **Source（不可信）** | HTTP：`request.args/form/json/headers/cookies`、`req.query/body/params/headers`、FastAPI / Flask 路由函式參數、Next.js `searchParams`、`await req.json()`。**LLM 輸出**：`resp.choices[i].message.content`、`msg.content[i].text`、`client.chat.completions.create()`、`client.messages.create()`、`completion()`、`llm.invoke()`、`agent.run()`、`generateText()`、tool call `arguments` |
| **Sink（危險）** | SQL：`cursor.execute/executemany`、`session.execute(text(…))`、`text()`、`Model.objects.raw()`、`db.query/raw/execute`、Prisma `$queryRawUnsafe`。Command：`subprocess.*(shell=True)`、`os.system/popen`、`child_process.exec/execSync`。HTML：`innerHTML/outerHTML/insertAdjacentHTML/document.write`、`dangerouslySetInnerHTML`、`Markup()`、`render_template_string()`、`HTMLResponse()`。另有 `eval`、`pickle.loads`、`yaml.load` 由 `p/security-audit` 涵蓋 |
| **Sanitizer** | `int()`、`uuid.UUID()`、`bindparam()`、`sql.Identifier()`、`shlex.quote()`、`DOMPurify.sanitize()`、`markupsafe.escape()`、`bleach.clean()` |

Semgrep 預設把「函式呼叫的汙點參數」傳播到回傳值，所以 `"…{}".format(x)`、`" + x`、f-string 都會傳遞污點；跨檔則需 Semgrep Pro 的 interfile 分析或 CodeQL。

### 2. 工具分工

| 能力 | Semgrep CE | Semgrep Pro | CodeQL |
|---|---|---|---|
| 單檔單函式污點 | ✔ | ✔ | ✔ |
| 跨函式（同檔） | 部分 | ✔ | ✔ |
| **跨檔跨模組**（上下文破碎的核心） | ✘ | ✔（interfile） | ✔ |
| 速度（中型 repo diff） | 秒–分 | 分 | 10 分–小時 |
| 授權 | LGPL 規則引擎 + 社群規則 | 商用 | GitHub 公開 repo 免費；私有需 GHAS |
| 自訂規則難度 | 低（YAML） | 低 | 高（QL） |
| 在 vibesec 的位置 | L1 PR 階段 | L2 / L3 PR 階段 | 全層級全庫掃描（目前 CI 用的是 CodeQL default setup 與 Semgrep CE，Pro 未導入） |

其他可選：SonarQube（AI Code Assurance 品質閘門）、Snyk Code（ML + 符號執行，IDE 體驗佳，商用）。工具原生規則 `rule_id` 前綴 `semgrep:` / `checkov:` / `trivy:`；vibesec 自訂規則用 `vibesec.g3.*`。

### 3. IaC 三件必查

**IMDSv2**（`vibesec.g3.imdsv1-allowed`，CWE-918，blocking）。IMDSv1 讓任何 SSRF 直接 GET 取得實例角色憑證；IMDSv2 要求先 PUT 拿 session token，SSRF 通常做不到：

```hcl
resource "aws_instance" "app" {
  ami           = var.ami
  instance_type = "t3.small"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"   # ← IMDSv2 only；CKV_AWS_79 / CKV2_VIBESEC_1
    http_put_response_hop_limit = 1            # 容器內的 SSRF 也拿不到（CKV_AWS_341）
  }
}
```

`aws_launch_template` 同樣要有 `metadata_options`。G5 會用 URL 匯入端點對 `http://169.254.169.254/latest/meta-data/` 實測（白箱 → 黑箱）。

**CORS 萬用字元**（`vibesec.g3.cors-wildcard`，CWE-942，advisory）。IaC 層由 `CKV2_VIBESEC_2` 檢查 `aws_apigatewayv2_api.cors_configuration.allow_origins`、`aws_s3_bucket_cors_configuration.cors_rule.allowed_origins`、`aws_lambda_function_url.cors.allow_origins` 不含 `*`；程式層（`CORSMiddleware(allow_origins=["*"], allow_credentials=True)`、Express `cors({origin: true, credentials: true})`）由 `p/security-audit` 與 G5 回應標頭驗證。修法：明列來源；需要憑證時絕不可 `*`。

**Dockerfile root**（`vibesec.g3.dockerfile-root-user`，CWE-250，advisory；`CKV_DOCKER_3` / `CKV_DOCKER_8`）：

```dockerfile
FROM python:3.12-slim
RUN useradd --create-home --uid 10001 app
USER app             # ← 最後一個 USER 不得為 root
```

另：`CKV_DOCKER_7` 禁 `:latest`、`CKV_DOCKER_4` 用 COPY 不用 ADD；K8s `CKV_K8S_23` 非 root、`CKV_K8S_20` 禁 privilege escalation。

### 4. 其他 vibesec 規則（G3 範圍）

| 規則 | 偵測 | CWE | 層級 |
|---|---|---|---|
| `vibesec.g3.sql-string-concat`（py / js） | 污點 → SQL sink | CWE-89 | blocking |
| `vibesec.g3.sql-fstring-execute` | `execute(f"…")` / `%` / `.format` / `+`，或同一函式內先組進變數再執行（`q = f"…{x}…"; conn.execute(q)`，#581），無需來源 | CWE-89 | blocking |
| `vibesec.g3.command-injection`（py / js） | 污點 → shell（`shell=True`、`os.system`、`asyncio.create_subprocess_shell`、`child_process.exec`）。Python 版沒有可辨識的來源時，指令字串裡任何沒經過 `shlex.quote`／`int` 的變數都算不可信（#595 的維護者決定：非常值即擋）；`subprocess.run`／`asyncio.run` 本身不是來源，常值指令不命中 | CWE-78 | blocking |
| `vibesec.g3.command-injection-shell-argv`（py） | 污點 → 參數陣列裡的 shell 指令字串（`["sh", "-c", …]`，沒有 `shell=True`，#581） | CWE-78 | advisory（政策未列，`default_tier`） |
| `vibesec.g3.code-injection`（py） | 污點 → `eval()` / `exec()`（#581） | CWE-94 | advisory（政策未列，`default_tier`） |
| `vibesec.g3.xss-innerhtml`（js）、`vibesec.g3.xss-unescaped-render-py`（gate 內歸戶為 `xss-innerhtml`） | 污點（含 LLM 輸出）→ HTML sink | CWE-79 | advisory |
| `vibesec.g3.jwt-alg-none`（py / js） | `algorithms=["none"]`、`verify=False`、`verify_signature: False`（含先放進變數的 `options`）、以 `jwt.decode()`／`jwtDecode()` 結果的欄位做判斷（只排除 `exp`、`iat`、`nbf`、`iss`、`aud`、`jti`、`typ`、`alg`、`kid`，#581） | CWE-347 | blocking |
| `vibesec.g3.jwt-alg-confusion`（py / js） | `algorithms` 同時含 HS256 與 RS256 | CWE-347 | advisory |
| `vibesec.g3.actions-unpinned-action` | `uses: owner/repo@ref`，ref 非 40 位 commit SHA（workflow 與 composite `action.yml`；`./` 與 `docker://` 除外） | CWE-829 | advisory |
| `vibesec.g3.actions-pull-request-target` | `pull_request_target` 觸發卻引用 PR head／title／body／`head_ref` | CWE-94 | advisory |
| `vibesec.g3.actions-curl-pipe-shell` | workflow 與 composite `action.yml` 的 `run` 把 `curl`／`wget` 的輸出直接交給 shell 或 python（`\| bash`、`\| sudo sh`、`\| /bin/bash`、`\| env … bash`、`bash <(curl …)`、`bash -c "$(curl …)"`；`python -m`／`-c` 不算）；`generic` 模式，不受 semgrep 的 Bash 剖析失敗影響（#457） | CWE-829 | advisory |
| `vibesec.g2.hardcoded-llm-key` | 同一規則檔內的 G2 第二道 | CWE-798 | blocking |
| `vibesec.g4.*` | G4 的靜態部分（owner filter、RLS、agent tool）也由這支規則檔執行；本機 `scripts/g3_sast.py` 與 CI 都併入 G3 gate，規則 ID 保留 `vibesec.g4.*`；`scripts/g4_static.py` 不讀 semgrep 的結果 | — | — |

## 自動化作法

```bash
# ---- PR 階段（diff-aware；本機等價於 pr-gates.yml 的 G3 semgrep 步驟）----
# registry 規則集不得以 --config p/<名稱> 交給 semgrep（scripts/ci_invariants.py 的 semgrep_registry_wiring 會擋 workflow）：
# 先經 semgrep_registry.py fetch 下載、記 SHA-256，再以檔案路徑交給 --config（#374）。下載到工作區之外，避免被掃描
# 以下是腳本片段：失敗時 exit 1 結束整個腳本（在互動 shell 直接貼上會關掉終端機）
git fetch origin main   # --baseline-commit 需要 origin/main
CONFIGS=$(python3 -I scripts/semgrep_registry.py fetch --out /tmp/semgrep-rules \
  --record reports/semgrep-rulesets.json \
  config/semgrep/vibesec-rules.yaml p/owasp-top-ten p/security-audit)
# 與 CI 相同：取得失敗或沒有輸出 → 不執行 semgrep（G3 incomplete），不退回 --config p/<名稱>
[ $? -eq 0 ] && [ -n "$CONFIGS" ] || { echo "registry 規則集取得失敗：不執行 semgrep" >&2; exit 1; }
args=(); while IFS= read -r c; do args+=(--config "$c"); done <<< "$CONFIGS"
# -j 4：與 scripts/g3_sast.py 的 SEMGREP_MAX_JOBS 一致。CI 另加 --exclude _trusted，並以 `|| true` 吞退出碼
# （工具失敗改由 SARIF 缺席／自報失敗判 incomplete）
semgrep ci --disable-nosem --max-target-bytes=0 -j 4 --timeout 30 "${args[@]}" \
  --sarif --output reports/semgrep.sarif --baseline-commit origin/main
python3 -I scripts/semgrep_registry.py annotate --sarif reports/semgrep.sarif --record reports/semgrep-rulesets.json

# Checkov：Terraform / Dockerfile / K8s / GitHub Actions（soft-fail 由 harness 決定 exit code）
checkov -d . --config-file config/checkov/.checkov.yaml          # 輸出 reports/checkov/results_sarif.sarif

# Trivy misconfig（第二意見；與 Checkov 重疊處以 Checkov 為準）
trivy config . --format sarif --output reports/trivy-config.sarif # 本機示意；CI 的 trivy config 未設 severity 過濾

# ---- 夜間全量（nightly-full.yml；規則集同樣先 fetch，args 的組法同上）----
semgrep scan --disable-nosem --max-target-bytes=0 -j 4 --timeout 30 "${args[@]}" \
  --sarif --output reports/semgrep-full.sarif
# CodeQL：CI 由 GitHub Code scanning default setup 執行（語言 python、actions；query suite default）。以下為本機等價。
# .github/scripts/*.js 目前不在 default setup 的分析語言內；要掃 JS 另建 --language=javascript-typescript 的 database。
codeql database create /tmp/codeql-python --language=python --source-root .
codeql database analyze /tmp/codeql-python codeql/python-queries:codeql-suites/python-code-scanning.qls \
  --format=sarif-latest --output=reports/codeql-python.sarif
codeql database create /tmp/codeql-actions --language=actions --source-root .
codeql database analyze /tmp/codeql-actions codeql/actions-queries:codeql-suites/actions-code-scanning.qls \
  --format=sarif-latest --output=reports/codeql-actions.sarif
checkov -d . --config-file config/checkov/.checkov.yaml --check ''   # 清空 allow-list 跑全規則
```

掃其他專案（本機 harness；CI 的 G3 jobs 只掃本 repo）：

```bash
python3 scripts/g3_sast.py --target ../MultiAgentBeta [--base <ref>] --out-dir reports/raw/G3 --gate reports/gates/G3.json
```

以本 repo 的設定對目標跑三個工具，再由 `scripts/sarif_gate.py` 推導 G3 gate JSON（同一份規則對應、tier、coverage）；任一工具缺席／逾時／失敗、目標不是 git repo 根目錄 → `incomplete`。`--base` 只讓 semgrep diff-aware（`--baseline-commit`），checkov／trivy 仍全量。被測專案自己的設定不採信：

| 工具 | 做法 | 原因 |
|---|---|---|
| semgrep | 一律加 `--disable-nosem`（本 repo 也一樣，#442）；外部專案改掃副本（#317），本 repo 照舊在根目錄掃 `.` | `# nosemgrep` 是目標自己的抑制，寫在一般程式碼裡、不受 CODEOWNERS 把關，加一行就能讓發現消失；本 repo 的 harness 也不採信，與 PR 閘門、nightly、pre-commit 一致，例外只能經 blocking-policy 核准。semgrep 沒有選項可關掉 `.semgrepignore`，在受驗樹裡執行就會採信任何深度的 `.semgrepignore`；沒有 `.semgrepignore` 時又套用內建預設忽略（`tests/`、`vendor/`…）。所以外部專案的 semgrep 在副本上執行：full 模式以 `copy_tracked` 複製追蹤檔與未追蹤、未被 `.gitignore` 排除的檔（#568；未追蹤的檔只依目標自己的 `.gitignore` 排除（不看全域排除檔與 `.git/info/exclude`），並略過未追蹤的 `node_modules`、`.venv`、`venv`、`__pycache__`）；diff 模式（`--base`）以 `git clone --local --no-hardlinks` 複製，刪除後在副本裡 commit，`--baseline-commit` 傳在受驗樹解析出的 SHA。副本中任何深度的 `.semgrepignore` 都刪除，根目錄放一份空的（一併停用預設忽略），`status_reason` 寫「已移除目標專案的 N 個 .semgrepignore（…）；semgrep 的預設忽略已停用」。副本建不出來 → semgrep 記 error、G3 `incomplete`，不退回直接掃受驗樹。已知殘留：diff 模式的 baseline 一側由 semgrep 自己 checkout，仍套用 base commit 的 `.semgrepignore`，那些路徑的既有發現會被當成新增（偏嚴） |
| checkov | 掃目標**追蹤中檔案（含未追蹤、未被 `.gitignore` 排除的檔案，#568）的暫存副本**（去掉 `.checkov.yaml`／`.checkov.yml` 與 symlink），工作目錄為空的暫存目錄；SARIF 路徑改回相對目標根目錄 | checkov 會自動載入被掃目錄與工作目錄的 `.checkov.yaml`，可停用檢查，或以 `external-checks-dir` 載入並**執行**目標的 Python 檢查；symlink 可能指向主機上的檔案 |
| trivy | `trivy config <target>`，工作目錄為空的暫存目錄 | trivy 從工作目錄讀 `.trivyignore`／`trivy.yaml` |

registry 規則集（`p/owasp-top-ten`、`p/security-audit`）由 `scripts/semgrep_registry.py` 下載一次、算出 SHA-256，再把**同一份檔案**交給 `--config`，不再讓 semgrep 自己在執行時下載（#374）。以前同一份程式碼在不同時間掃描，G3 的結果時有時無（nightly 11/23 與 11/24 掃同一個 commit，`validate.py:520` 的 `tainted-env-args` 一次有、一次沒有），卻沒有任何紀錄能分辨是規則集變了，還是 semgrep 不穩定；另外下載一份來算雜湊也沒用，因為 semgrep 會自己再下載一次，兩次的內容可能不同。名稱、SHA-256、位元組數與下載時間寫到 `<out-dir>/semgrep-rulesets.json` 並印進 log；任一份下載失敗、HTTP 狀態不是 200，或內容不是 semgrep 規則檔，semgrep 就記 error、G3 記 `incomplete`，不退回 `--config p/<名稱>`。內容不是 UTF-8 或不是規則檔時，原因會附上收到的位元組數與前 200 bytes（以 bytes 的 repr 轉義成一行），從 log 就能分辨收到的是錯誤頁、空內容還是別的東西。規則集不收進 repo（registry 規則多半採 Semgrep Rules License，公開 repo 重新散布可能不被允許）。本機的 `g3_sast.py`、`pr-gates.yml` 與 `nightly-full.yml` 都用這個方式：CI 下載到 `$RUNNER_TEMP`（工作區之外），紀錄同時寫進 SARIF 每個 run 的 `properties.vibesec_semgrep_rulesets` 並以 artifact 上傳（`reports/semgrep-rulesets.json`）。取得失敗時，pr-gates 不執行 semgrep、沒有 SARIF，G3 記 `incomplete`；nightly 的 job 變紅。`scripts/ci_invariants.py` 的 `semgrep_registry_wiring` 擋下 workflow 再出現 `--config p/`，也要求 semgrep 帶 `-j`，數值取自 `scripts/g3_sast.py` 的 `SEMGREP_MAX_JOBS`。`.pre-commit-config.yaml` 仍直接用 registry，沒有記錄雜湊。三處的規則集都必須等於 `vibesec.yaml` 的 `semgrep_rules`：workflow 由 `ci_invariants.semgrep_ruleset_drift` 比對每一次 `semgrep_registry.py fetch` 的參數（以集合比對，因為 semgrep 合併所有 `--config`，順序不影響結果；重複的項目與「沒有任何 fetch」也報錯，#387），pre-commit 由 `precommit_semgrep_drift` 比對；不一致時 `validate.py` 報錯。

semgrep 的平行數一律帶 `-j min(CPU 核心數, 4)`（`SEMGREP_MAX_JOBS`；`os.cpu_count()` 讀不到時用 1），本 repo 與外部專案、full 與 diff 模式都一樣（#344）。semgrep 1.179.0 的預設平行數是全部核心；在 32 核心的機器上掃多個檔案時，約一半的執行會無訊息 `exit 2`（G3 記 `incomplete`），`-j` 不大於 8 時實測不會發生。上限取 4，與 CI runner 的 4 vCPU 一致。CI 的 `pr-gates.yml`、`nightly-full.yml` 也帶 `-j 4`（#374），由 `ci_invariants` 確認它跟 `SEMGREP_MAX_JOBS` 一致。

單一規則對單一檔案的逾時一律 `--timeout 30`（`SEMGREP_RULE_TIMEOUT`），本機、兩個 workflow 與 pre-commit 相同。預設 5 秒不夠：`vibesec.g3.command-injection` 掃 `scripts/ci_invariants.py` 單獨跑就約 4 秒，平行掃描時超過；同一檔案 3 條規則逾時（`--timeout-threshold` 預設 3），其餘規則會跳過該檔。

外部專案也不套用本 repo blocking-policy 的 `exceptions`；`checkov:skip=`／`bridgecrew:skip=`、`trivy:ignore`／`tfsec:ignore` 行內註解工具一定會採信 → 列進 `status_reason`。`config/checkov/.checkov.yaml` 的 `skip-path`（`node_modules`、`.venv`、`venv`、`dist`、`build` 這幾個完整目錄名，錨定的 regex，#548）對所有目標相同。

工作流對應：`pr-gates.yml`（`semgrep ci` 加 `--baseline-commit`，再加 Checkov 與 Trivy config）、`nightly-full.yml`（全量）；CodeQL 由 Code scanning default setup 執行。所有 SARIF 由 harness 合併進 `reports/vibesec.sarif`，`rule_id` 對 `config/catalogs/cwe-map.yaml` 補 CWE / control_id。

**支援範圍**：本 repo 自訂的 semgrep 規則（`config/semgrep/vibesec-rules.yaml`）涵蓋 Python、JavaScript／TypeScript、Supabase SQL migration 與 GitHub Actions workflow；各規則支援的語言以該檔的 `languages` 為準。其他語言只靠 registry 規則集（`p/owasp-top-ten`、`p/security-audit`），沒有本 repo 的評測案例。IaC 由 Checkov 與 Trivy config 掃描。

## 工具與設定檔

| 工具 | 用途 | 設定 |
|---|---|---|
| Semgrep CE / Pro（semgrep.dev） | 污點分析、自訂規則、PR 首選 | `config/semgrep/vibesec-rules.yaml` + `p/owasp-top-ten` + `p/security-audit` |
| CodeQL | 跨檔跨函式（結果在 GitHub Code Scanning 作為證據，目前未接進任何閘門裁決，屬 advisory／證據型） | GitHub Code scanning default setup（repo 設定；不在 `nightly-full.yml`，以免與 default setup 衝突） |
| Checkov | Terraform / Dockerfile / K8s / GHA / secrets | `config/checkov/.checkov.yaml`、`config/checkov/custom/*.yaml` |
| Trivy（`trivy config`） | IaC 第二意見 | — |
| `scripts/g3_sast.py` | 本機／harness：三個工具 → G3 gate JSON；`--target` 掃其他專案 | 同上三份設定 |
| Dependabot（github-actions） | 已釘 SHA 的 Actions 自動升級 PR（每週、cooldown 14 天，與 G1 一致）；升級 PR 照常跑閘門 | `.github/dependabot.yml` |
| KICS（可選） | IaC 第三意見；Terraform / CloudFormation / Ansible | — |

## 阻擋政策

CI 的閘門狀態由 `pr-gates.yml` summary job 以 `scripts/sarif_gate.py` 從semgrep、Checkov、Trivy config 的 SARIF推導（gate JSON，`schemas/gate-result.schema.json`）：外部工具規則經 `config/catalogs/cwe-map.yaml` 的 `implemented_by` 對回 vibesec 規則，tier 依 `config/policy/blocking-policy.yaml`（含 `tier_overrides` 與未過期的 `exceptions`）；有 blocking → `fail`；任一工具輸出缺席、無法解析或 SARIF 自報執行失敗（`invocations[].executionSuccessful: false`、沒寫 `executionSuccessful` 而 `exitCode` 非 0，或 `toolExecutionNotifications`／`toolConfigurationNotifications` 有 `warning` 以上的通知）、`results` 內有不是物件的項目、結果解析不出規則 ID（沒有 `ruleId`、`rule.id`，`ruleIndex` 也對不到；#584）→ `incomplete`；其餘 → `pass`。執行通知不分種類一律算（fail-closed，#456）：工具剖析失敗、規則逾時與不認得的通知，都代表有規則在某個檔案上沒有實際跑完；未完成原因依「種類 × 檔案」彙整。summary job 也在 log 印出各工具的通知清單（`scripts/sarif_notifications.py`），nightly 的全量 semgrep 印出同格式的清單供比對。本 repo semgrep 規則以規則檔的 `metadata.vibesec_rule_id` 歸戶（semgrep 的 SARIF 不帶自訂 metadata，由規則檔反查；例如 `supabase-table-without-rls` → `vibesec.g4.supabase-rls-disabled`，L3 升為 blocking；為避免單檔規則在跨檔啟用 RLS 時誤報，G3 推導時由 `sarif_gate.filter_crossfile_rls` 重用 `g4_static` 的同目錄排序邏輯過濾已在後續 migration 啟用 RLS 的表，#635）。enforce 模式下 incomplete 是否擋 merge 依政策的 `incomplete_gate_is_blocking_in_enforce`。

| 條件 | 層級 |
|---|---|
| `vibesec.g3.sql-*`、`command-injection`、`jwt-alg-none`、`imdsv1-allowed` | blocking |
| `vibesec.g3.xss-*`、`jwt-alg-confusion`、`command-injection-shell-argv`、`code-injection` | advisory |
| `checkov:CKV_AWS_79`、`CKV2_VIBESEC_1`（經 cwe-map `implemented_by` 對到 `vibesec.g3.imdsv1-allowed`） | blocking |
| 其他 `semgrep:`、`checkov:`、`trivy:` 原生規則（沒有對到 vibesec 規則者） | advisory（`default_tier`；不看工具自己的 severity） |
| `vibesec.g3.cors-wildcard`、`dockerfile-root-user` | advisory |
| Semgrep 逾時（`timeout_seconds: 900`，僅本機 `g3_sast.py` 生效）或規則載入失敗 | `incomplete` |
| SARIF 有 `warning` 以上的執行通知（工具剖析失敗、規則逾時、其他通知；#456） | `incomplete`（blocking 0）；semgrep 1.179 無法剖析部分含中文的 workflow 與 YAML（#457、#461），改到這些檔案的 PR 會是 `incomplete` |
| 白箱靜態發現 → 由 G5 / G6 證實可利用 | `evidence_grade` E1/E2 → E3，priority 依政策升級 |

`soft-fail: true` 只是讓 Checkov 不自行中止 job；是否擋 PR 由 `config/policy/blocking-policy.yaml` 決定。

## 對應控制（ASVS、CWE、LLM Top 10、MAESTRO）

| 類型 | ID |
|---|---|
| ASVS 5.0（節層級，自編） | `ASVS5-V1.1` 輸出編碼、`ASVS5-V1.2` 注入防範、`ASVS5-V1.3` 淨化 / SSRF / eval、`ASVS5-V1.4` 反序列化 / XXE、`ASVS5-V2.2` 輸入驗證、`ASVS5-V3.3` CORS / CSP、`ASVS5-V5.2` 檔案路徑、`ASVS5-V9.1` JWT、`ASVS5-V13.2` 後端通訊 / IMDS |
| CWE | `CWE-89`、`CWE-78`、`CWE-94`、`CWE-79`、`CWE-347`、`CWE-918`、`CWE-942`、`CWE-250`、`CWE-798` |
| LLM Top 10 2025 | `LLM05:2025` Improper Output Handling（LLM 輸出為污點來源） |
| MAESTRO | `MAESTRO-L4` Deployment & Infrastructure（IMDSv2、容器 root） |

## 驗證方式

1. **規則語法**：`semgrep --validate --config config/semgrep/vibesec-rules.yaml`（本 repo 已驗證：23 條規則、0 錯誤）。
2. **正例 / 反例 fixture**（`evals/cases/g3/`，由 `scripts/run_evals.py` 以 CI 同一份 semgrep 規則與 `.checkov.yaml` 實測）：
   - `cur.execute(f"… '{owner}'")` → `sql-fstring-execute`（`g3-sql-fstring-pos-01`，不需污點來源）；`cur.execute("… = ?", (owner,))` → 無（`g3-sql-fstring-neg-01`）。
   - LLM 輸出（`choices[0].message.content`）以 f-string 進 `db.execute` → `sql-string-concat`（`g3-sqli-pos-01`，證明 LLM 來源有效）；`%s` 參數化 → 無（`g3-sqli-neg-01`）。
   - `el.innerHTML = params.get('q')` → `xss-innerhtml`（`g3-xss-pos-01`）；`textContent` → 無（`g3-xss-neg-01`）。
   - FastAPI 路由參數 `+` 拼接進 `HTMLResponse` → `xss-unescaped-render-py`（`g3-xss-py-pos-01`）；先 `html.escape()` → 無（`g3-xss-py-neg-01`）。
   - 同檔 helper `q = f"… '{name}'"; conn.execute(q)` → `sql-fstring-execute`（`g3-sql-helper-pos-01`）；字串常值相接、值以參數帶入 → 無（`g3-sql-helper-neg-01`）。
   - `["sh", "-c", "ping -c 1 " + host]` → `command-injection-shell-argv`（`g3-cmdi-shc-pos-01`）；指令是常值、`host` 以 `$1` 傳入 → 無（`g3-cmdi-shc-neg-01`）。`asyncio.create_subprocess_shell(f"…{host}")` → `command-injection`（`g3-cmdi-async-pos-01`）；`create_subprocess_exec` → 無（`g3-cmdi-async-neg-01`）。沒有來源的變數（`g3-cmdi-nosrc-pos-01`）、`os.system(cmd)`（`g3-cmdi-ossystem-pos-01`）→ `command-injection`；常值指令（`g3-cmdi-const-neg-01`）、經 `shlex.quote` 的變數（`g3-cmdi-quote-neg-01`）→ 無（#595）。
   - 路由參數進 `eval()` → `code-injection`（`g3-codeinj-pos-01`）；`ast.literal_eval()` → 無（`g3-codeinj-neg-01`）。
   - `opts = {"verify_signature": False}; jwt.decode(…, options=opts)` → `jwt-alg-none`（`g3-jwt-opts-pos-01`）；`opts` 沒有停用驗簽 → 無（`g3-jwt-opts-neg-01`）。
   - `const user = jwtDecode(…); if (user.role === 'admin')` → `jwt-alg-none`（`g3-jwt-decode-authz-pos-01`）；`const payload = jwt.decode(token); if (payload.exp)` → 無（`g3-jwt-decode-authz-neg-01`）。
   - `jwt.decode(t, k, algorithms=["RS256","HS256"])` → `jwt-alg-confusion`（`g3-jwt-confusion-pos-01`）；`["RS256"]` → 無（`g3-jwt-confusion-neg-01`）。
   - Terraform `http_tokens = "optional"` → `CKV_AWS_79` + `CKV2_VIBESEC_1`（`g3-imds-pos-01`）；`http_tokens = "required"` → 無（`g3-imds-neg-01`）。
   - `aws_apigatewayv2_api` 的 `allow_origins = ["*"]` → `CKV2_VIBESEC_2` → `cors-wildcard`（`g3-cors-pos-01`）；明列網域 → 無（`g3-cors-neg-01`）。
   - Dockerfile 沒有 `USER` → `CKV_DOCKER_3` → `dockerfile-root-user`（`g3-docker-root-pos-01`）；最後切到非 root `USER` → 無（`g3-docker-root-neg-01`）。
3. **Checkov 自訂政策載入**：`checkov --list --external-checks-dir config/checkov/custom | grep CKV2_VIBESEC` 顯示兩條。
4. **時效**：PR 階段 wall-clock < 5 分鐘；超過時先移除 `p/security-audit` 的低信心規則而非關閉閘門。
5. **跨檔案例**：source 在 `routers/`、sink 在 `services/` 的 fixture，CE 漏報、CodeQL / Pro 命中 → 應在 summary 標記「需全庫跨檔分析（CodeQL default setup 結果）」（尚未實作），不得因 CE 漏報記 pass。
6. **SARIF 完整性**：每筆結果有 `ruleId`、`locations[].physicalLocation`、`properties.cwe`；上傳 Code Scanning 後能在 PR 看到註解。
