# 02 G1 相依性與供應鏈（白箱；管線最前端）

| 項目 | 值 |
|---|---|
| 閘門 ID | `G1` |
| 性質 | 白箱、確定性、每次 commit / PR 與相依變動；`order: first` |
| 設定 | `vibesec.yaml` → `gates.g1_supply_chain`（`cooldown_days: 14`、`min_weekly_downloads: 1000`、`unmaintained_days: 730`、`scan_agent_rule_files`、`order: first`（鎖定值）、`timeout_seconds: 600`） |
| 細部參數 | `config/slopsquat/cooldown.yaml`、`config/slopsquat/popular-npm.txt`、`config/slopsquat/popular-pypi.txt`、`config/slopsquat/blacklist.yaml`、`config/slopsquat/allowlist.yaml`（固定路徑，docs/08 §2；以前 `vibesec.yaml` 的 `popular_lists`、`blacklist`、`allowlist` 沒有讀取者，#386 刪除） |
| 負責 | DevOps / 平台 |

## 對抗成因

**幻覺套件（Slopsquatting）**：研究量測 LLM 在產生程式碼時推薦的套件約 19.7%–20% 不存在，而且 58% 的幻覺名稱在重複詢問時會再次出現。可預測 = 可搶註：攻擊者只要把常見幻覺名稱註冊到 npm / PyPI 並放入惡意 `postinstall`，等開發者「全部接受」AI 的 `npm install` 建議即可。

**供應鏈蠕蟲**：Nx s1ngularity 與 Shai-Hulud 兩起 npm 事件的共同手法是 `postinstall` 在安裝瞬間執行，呼叫受害者本機已登入的 Claude / Gemini CLI 去搜尋並搜刮 `~/.aws`、`~/.npmrc`、`.env`、GitHub token，再用這些 token 自我傳播。Flooding Dropper 類蠕蟲則多藏在剛發布的新版本裡。

**原則：絕不自動安裝 LLM / Agent 直接輸出的未知套件。**

## 觸發時機與性質

- **每次 commit / PR**（diff 範圍）：只對 lockfile / manifest / 規則檔 diff 中「新增或變更版本」的套件做 Registry 查詢；SBOM 與漏洞比對則對整個 lockfile 跑。
- **`order: first`**：G1 必須在任何 `npm ci` / `pip install` 之前執行，因為惡意 postinstall 會在安裝瞬間執行；CI job 在 G1 通過前只允許解析 lockfile，不允許安裝。`order: first` 是鎖定值（ADR 0006），由 `ci_invariants.g1_first` 落實：pr-gates 中 `repo-validate`、`lockfile-check` 以外的每個 job 都要經由 `needs` 直接或間接依賴 `g1-supply-chain`，否則 `validate.py` 報錯（#387）。
- 夜間（`nightly-full.yml`）重跑 SBOM、grype 漏洞比對、KEV／EPSS 富化、維護狀態與 SBOM provenance：昨天安全的套件今天可能進了 KEV。夜間**沒有**呼叫 `g1_slopcheck.py`，四層檢查只在 PR（diff 模式）與 pre-commit（`--staged`）執行。冷卻期是時間函數，昨天被擋的版本今天可能已滿 14 天，要重跑 PR 的 G1 job 才會重新判定。
- `timeout_seconds: 600`：pr-gates 的 G1 job 以它換算的 `timeout-minutes: 10` 執行（`ci_invariants.job_timeouts`，#389），每個 registry 請求另有 8 秒逾時；job 逾時不產生閘門結果，視同缺席 → `incomplete`。Registry API 失敗 → `incomplete`，不得記 pass。

## 核心任務

四層防禦，任一層命中 blocking 即停止安裝：

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ 第 1 層  官方 Registry 存在性與健康度快篩                                        │
│   npm: registry.npmjs.org/<pkg>  + api.npmjs.org/downloads/point/last-week     │
│   pypi: pypi.org/pypi/<pkg>/json + pypistats                                   │
│   不存在 → block   週下載 < 1000 → high risk   首次發布 < 30 天 → block           │
│   只有 1 個版本 / 維護者 30 天內變更 → high risk（尚未實作）                         │
├──────────────────────────────────────────────────────────────────────────────┤
│ 第 2 層  名稱相似度與幻覺黑名單                                                  │
│   對 popular-npm.txt / popular-pypi.txt：difflib ratio ≥ 0.85                    │
│   或編輯距離 ≤ 2（≤ 5 字元的名稱 ≤ 1；不足 4 字元不比編輯距離）                  │
│   且名稱不相等 → 疑似 typosquat（axois vs axios）                                │
│   blacklist.yaml 命中 → block / warn                                            │
│   掃描範圍：package.json、requirements.txt、lockfile，以及 .cursorrules、         │
│   AGENTS.md、SKILL.md、**/*.md 內的 pip install / npm i 指令                      │
├──────────────────────────────────────────────────────────────────────────────┤
│ 第 3 層  安裝階段 Hook 靜態與動態檢查                                            │
│   npm: scripts.preinstall / install / postinstall / prepare（名單取自 cooldown.yaml）│
│   python: setup.py / pyproject build hooks（尚未實作）                           │
│   啟發式：網路外連 + 環境變數讀取 + 憑證路徑（~/.aws ~/.npmrc ~/.claude …）         │
│          + 呼叫本機 AI CLI（claude -p / gemini -y）+ base64 解碼後 eval            │
│   動態（規劃，尚未實作）：無網路沙箱安裝並以 strace / 代理觀察外連                  │
├──────────────────────────────────────────────────────────────────────────────┤
│ 第 4 層  新套件 / 新版本 7–14 天冷卻期                                           │
│   發布時間距今 < cooldown_days（本 repo 14）→ CI 拒絕建置或要求安全團隊人工審查        │
│   例外只能走 allowlist.yaml（需 approved_by + expires）                           │
└──────────────────────────────────────────────────────────────────────────────┘
          │ 全數通過
          ▼
  syft 產 CycloneDX SBOM → grype / trivy 比對 NVD / OSV → EPSS + CISA KEV 加值 → 優先修補真實可達的漏洞
```

### 第 1 層：Registry 健康度

| 檢查 | 門檻（`config/slopsquat/cooldown.yaml`） | 判定 |
|---|---|---|
| 存在性 | `GET https://registry.npmjs.org/<pkg>` / `GET https://pypi.org/pypi/<pkg>/json` 回 404 | **block**：`vibesec.g1.hallucinated-package` |
| 週下載 | `GET https://api.npmjs.org/downloads/point/last-week/<pkg>` → `downloads`；**只適用於 npm**：PyPI 沒有這項資料，`g1_screen._judge_pypi` 只檢查冷卻期 | `< min_weekly_downloads (1000)` → advisory `vibesec.g1.low-download-package`（目前永遠 advisory，升 blocking 的邏輯尚未實作） |
| 首次發布 | 未來可能加入的檢查（尚未實作，沒有對應設定）：需要 npm `time.created`、PyPI 最早的 `upload_time_iso_8601` | —（目前不檢查） |
| 版本數 / 維護者 | 未來可能加入的檢查（尚未實作，沒有對應設定）：需要 npm `versions` 長度與 `maintainers`；PyPI 沒有維護者變更紀錄 | —（目前不檢查） |

可選工具：SlopCheck、DevSentinel、Socket（行為分析與幻覺套件偵測）；它們的結果以 `rule_id` 前綴保留原名。

### 第 2 層：相似度與黑名單

正規化：小寫；PyPI 把 `_`、`.` 視同 `-`（PEP 503）；npm 只轉小寫。另有同形字／分隔符加強比對（`_defang`，對應 cooldown.yaml 的 `homoglyph_check`／`separator_variants`）：把 confusable 群組 `{0,o}{1,i,l}{3,e}{5,s}{7,t}` 折疊並去分隔符後，若與熱門套件相同（但正規化後不相等），即判 typosquat（補編輯距離門檻抓不到的 `m1cr0s0ft`、`leftpad`）。對熱門套件名單（`popular-npm.txt`、`popular-pypi.txt`）每個名稱計算：

```python
import difflib
def suspicious(name, popular):          # name、popular 都已正規化
    for p in popular:
        if name == p: continue
        ratio = difflib.SequenceMatcher(None, name, p).ratio()
        # 編輯距離用 optimal string alignment：相鄰字母易位算 1（axois → axios）
        limit = 1 if len(name) <= 5 else 2   # 短名改兩個字母已是另一個字（zipp／pip、hpack／black）
        if ratio >= 0.85 or (len(name) >= 4 and 0 < osa_distance(name, p) <= limit):
            return p   # 疑似 typosquat of p
```

短名（`min_name_length`，預設 4）只限制編輯距離那一支：未滿 4 個字元的名稱不比對編輯距離，但 difflib ratio 與上面的同形字／分隔符比對照常做（`scripts/g1_screen.py` 的 `similarity_check`）。

- 命中 → `vibesec.g1.hallucinated-package`（blocking）。**已成熟的套件降為 advisory**（#553）：知名的合法套件名稱本來就可能與熱門清單相近（`preact`～`react`、`nuxt`～`next`、`boto`～`boto3`、`tomlkit`～`tomli`、`pipx`～`pip`）。編輯距離／difflib 那一支命中時，若同一次執行查到的 registry 資料顯示套件已成熟，改記 advisory 的 typosquat 疑慮（發現保留，`reason` 寫明成熟的依據，需人工確認）。成熟的門檻（`scripts/g1_screen.py` 的常數）：首次發布滿 365 天，且 npm 上週下載 ≥ 10,000；PyPI 的 JSON API 沒有下載量，改看至少 10 個有上傳檔案的版本（維護者決定）。registry 查不到、資料不完整、離線，或命中的是同形字／分隔符與黑名單 → 維持 blocking。這不是 allowlist：不需核准、不跳過檢查，只依同一次查詢的事實調整 tier。相似的熱門套件名稱寫在發現的 `reason` 字串裡；黑名單命中時，條目的 `looks_like`（正確名稱）也只附在 `reason` 字串，沒有獨立欄位。
- `blacklist.yaml` 的 `status` 分三類：`confirmed_malicious`（曾被下架 / CERT 證實，例如 `crossenv`、`colourama`、`jeIlyfish`、`torchtriton`）、`hallucination_prone`（`axois`、`reqeusts`、`python-dotenv-env`、`yaml`、`beautifulsoup`；`huggingface-cli` 也是 LLM 常捏造的名稱，PyPI 上並不存在，真正提供該指令的套件是 `huggingface-hub`）、`confusable_legit`（真實存在但易混淆，例如 `sklearn` 應為 `scikit-learn`、`pytorch` 應為 `torch`）。
- **規則檔也要掃**（`scan_agent_rule_files: [".cursorrules", "AGENTS.md", "SKILL.md", "**/*.md"]`）：AI 助手會「照做」規則檔裡要它用 pip 安裝某個套件的指示（這裡刻意不寫成可執行指令：本檔也在掃描範圍內，寫成指令會被當真去查 registry）；在這些檔案發現未知 / 黑名單套件 → `vibesec.g1.rules-file-unknown-package`。帶值旗標後面的是檔案、路徑或 URL，不是套件名（`pip install -r requirements.txt`、`-e git+https://…`、`--index-url …`、`npm install --registry …`；清單見 `scripts/g1_screen.py` 的 `VALUE_FLAGS`）；同一個檔重複提及同一個套件只記一次。掃哪些檔取 `vibesec.yaml` 的 `scan_agent_rule_files` 與 `cooldown.yaml` 的 `agent_rule_files` 聯集（含 `CLAUDE.md`、`.cursor/rules/**/*.mdc`）；安裝指令除內建樣式（`pip`／`pipx`／`uv pip install`、`python -m pip install`、`uv`／`poetry`／`pdm`／`rye add`、`npm`／`pnpm`／`yarn`／`bun add|install|i`）外，另比對 `cooldown.yaml` 的 `install_command_regex`，兩者取聯集。G1 不掃規則檔裡的隱形 Unicode；那是 G4 的 `scripts/g4_static.py`（`vibesec.g4.rules-file-invisible-unicode`，控制 `VS-G4-RULES-FILE-UNICODE`）。
- **安裝指令檔也要掃**（#397，GLOSSARY.md「安裝指令檔」）：`Dockerfile`、`Containerfile`、`*.dockerfile`、`Dockerfile.*`、`*.sh`、`*.bash`（任何目錄，比對檔名；程式常數 `scripts/g1_screen.py` 的 `INSTALL_COMMAND_FILE_GLOBS`，設定只能多掃規則檔、不能把這些拿掉）裡的 `RUN pip install …`、`npm i …` 會在建置時真的安裝。抽取方式與規則檔相同，但先把結尾是 `\` 的續行接起來（markdown 規則檔不接）；`&&`、`;`、`|` 之後的不算同一個指令。只檢查存在性、相似度與黑名單：沒有版本，所以不查冷卻期。registry 查無 → `vibesec.g1.hallucinated-package`（不改名成規則檔的規則）。不納入：`.github/workflows/*.yml`、`Makefile`、`justfile`、`package.json` 的 `scripts`；npm／PyPI 以外的安裝指令（`go install`、`cargo install`）也不看。規則檔或安裝指令檔讀不到 → `incomplete`，原因含路徑與例外類型（以前當成沒有提及任何套件）。

### 第 3 層：安裝鉤子

G1 不下載 tarball，資料來源如下：

- **npm 套件**：讀 registry metadata 中該版本的 `scripts`，取自 `scripts/g1_registry.py`。只檢查 hook 指令字串本身，不展開它呼叫的檔案。版本不在 npm 發布紀錄時拿不到 `scripts` → `incomplete`。
- **專案自己的 `package.json`**：`scripts` 照同一張表檢查（`scripts/g1_screen.py` 的 `self_install_hooks`）。
- **PyPI 套件**：metadata 沒有對應資料，安裝腳本（setup.py／build hooks）沒有檢查，`VS-G1-INSTALL-HOOK` 記 `untested`（見「自動化作法」第 6 點）。

| 訊號 | 正則（摘自 `cooldown.yaml.install_hooks.suspicious_patterns`） | 判定 |
|---|---|---|
| 網路 | `curl|wget|fetch(|http.request|axios|urllib.request|requests.(get|post)|socket.connect` | 與下列任一併存 → block |
| 環境變數 | `process.env|os.environ|os.getenv|$...TOKEN/SECRET/KEY/PASSWORD` | 網路 + 環境變數 → **block** `vibesec.g1.postinstall-egress`（CWE-506） |
| 憑證路徑 | `~/.aws`、`~/.npmrc`、`~/.pypirc`、`~/.ssh`、`~/.claude`、`~/.config/gcloud`、`~/.docker/config.json`、`~/.gitconfig`、`~/.netrc`、`~/.kube/config`、`.env` | **block** |
| 濫用本機 AI CLI | `claude|gemini|codex|aider` 搭配 `-p|--print|-y|--yes|--dangerously-skip-permissions` | **block**（Nx s1ngularity / Shai-Hulud 手法） |
| 動態執行 | `child_process|execSync|subprocess|os.system|eval(|new Function(`、`base64 … decode`、管線交給 shell（`| sh`） | 與網路併存（例如 `curl … \| sh`）→ **block**；單獨出現 → advisory |

實作：`scripts/g1_screen.py` 依上表分類 npm `preinstall`／`install`／`postinstall`／`prepare`。只有網路（例如單純 `wget` 下載）→ advisory；不含任何可疑樣式的 hook（例如 `node-gyp rebuild`）不判 `postinstall-egress`。

```bash
# 人工查看 G1 檢查的資料：npm registry metadata 中該版本的安裝階段 scripts（不下載、不安裝）
curl -s "https://registry.npmjs.org/<pkg>" | jq --arg v "<ver>" '.versions[$v].scripts | {preinstall, install, postinstall, prepare}'
```

動態（規劃，尚未實作；L2 以上建議）：在無網路 egress 的容器內 `npm ci --ignore-scripts=false` 並用 `strace -f -e trace=network` 或 mitmproxy 記錄；任何外連即 block。

### 第 4 層：冷卻期

```
publish_time = npm: time[<version>] | pypi: releases[<version>][0].upload_time_iso_8601
if now - publish_time < cooldown_days(14):  → vibesec.g1.cooldown-violation (blocking)
```

- 允許範圍 7–14 天，本 repo 取上限 14。門檻只由 `vibesec.yaml` 的 `gates.g1_supply_chain.cooldown_days` 與 `min_weekly_downloads`（≥ 1）設定，沒有預設值，`cooldown.yaml` 也不再有 `thresholds`：缺席、不是整數或超出範圍 → G1 `incomplete`，`status_reason` 寫明是哪個鍵、哪裡有問題（AGENTS.md 規則 2，#388，**行為變嚴**：外部專案或測試用的樹缺這兩個鍵時，G1 從 pass 變成 `incomplete`）。
- 緊急安全修補走 `allowlist.yaml`（`bypass: [cooldown]`、`expires` ≤ 14 天、`approved_by` 為 AppSec）。
- 冷卻期對「既有套件的新版本」同樣適用；lockfile 鎖版本是前提（沒有 lockfile 時的 `fail` 判定尚未實作）。

### 通過後：SBOM 與漏洞加值

PR 與本機的 SBOM 由 `scripts/g1_sbom.py` 產生並驗證（控制 `VS-G1-SBOM`），三件事都做到才算 pass：

1. **乾淨的樹、可重現**：以 `git archive` 匯出受測 commit（不讀工作目錄，本機裝過的 `node_modules`、`.venv` 不會混入），syft 產生兩次，`components[]` 集合必須相同（忽略 serialNumber、timestamp、bom-ref）。
2. **格式**：`bomFormat: CycloneDX`、`specVersion` 1.4 以上、`components` 為清單。
3. **完整**：每個鎖定檔（`package-lock.json`、`uv.lock`、`poetry.lock`、檔名含 requirements 的 `.txt` 中以 `==` 釘選者）釘選的套件版本都要以 purl 出現在 SBOM。漏列的套件不會被 grype 與 KEV 比對，所以缺漏 → `vibesec.g1.sbom-incomplete`（一個鎖定檔一筆，tier 依 blocking-policy），`VS-G1-SBOM` 記 fail。
   - syft 預設不收 npm devDependencies；建置工具在建置時會執行，屬供應鏈範圍，所以固定開啟 `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES`。對 chinchiang/MultiAgentBeta 實測，沒開時 `frontend/package-lock.json` 的 119 個套件漏列 111 個。

缺 syft、syft 失敗、格式不符、兩次產出不同，或受驗樹含尚無解析器的鎖定檔（`pnpm-lock.yaml`、`yarn.lock`、`bun.lock`、`bun.lockb`、`Pipfile.lock`、`pdm.lock`、`pylock*.toml`），或含不支援的生態系的清單檔（與快篩同一份 `UNSUPPORTED_ECOSYSTEMS`，例如 `Cargo.lock`、`go.sum`、`go.mod`、`pom.xml`，#398）→ `incomplete`（exit 2），`VS-G1-SBOM` 記 untested，`status_reason` 例如「不支援的生態系（rust：Cargo.lock），無法核對 SBOM 是否完整」。npm／PyPI 的鎖定檔照常核對，缺漏照常回報。

**nightly 的 SBOM 沒有經過這些驗證**：`nightly-full.yml` 的 g1-full job 直接執行 `syft dir:.`（掃 checkout 出來的工作目錄，不經 `git archive`，只產生一次），不呼叫 `g1_sbom.py`，所以沒有可重現與完整性核對。這份 SBOM 是 nightly 的 grype 與 KEV 比對、`scripts/g1_maintenance.py`、SBOM provenance 簽發與 `scripts/g1_provenance.py` 驗證的輸入；它漏列的套件，這些檢查也看不到。

```bash
python3 scripts/g1_sbom.py --target . --sbom reports/sbom.cdx.json \
  --sarif reports/g1-sbom.sarif --json reports/g1-sbom.json --merge-gate reports/g1-gate.json
grype sbom:reports/sbom.cdx.json -o sarif --file reports/grype.sarif
# 示意；CI 實際使用 trivy-action（scan-type: fs）
trivy sbom reports/sbom.cdx.json --format sarif --output reports/trivy.sarif --scanners vuln
trivy fs . --scanners vuln,secret,misconfig --format sarif --output reports/trivy-fs.sarif
# 加值（記錄查詢日；不做乘法）
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2025-XXXXX"      # → epss, percentile, date
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | jq '.vulnerabilities[] | select(.cveID=="CVE-2025-XXXXX")'
```

每個 CVE 的 finding 分欄記 `cvss_vector / cvss_score / epss / epss_date / kev / kev_date`（AGENTS.md 規則 4）。KEV 命中 → 升 blocking 且 priority P1；EPSS 只用來排序修補順序，不改嚴重度。實作：PR（pr-gates G1，結果併入 `g1-gate.json`，依 mode 決定是否阻擋）與 nightly 都以 `scripts/g1_kev.py` 比對 grype 結果與 CISA KEV feed，命中即發出 `vibesec.g1.kev-hit`（SARIF；Code Scanning 分類 PR 是 `vibesec-g1-kev`、nightly 是 `vibesec-nightly-kev`）並以退出碼 1 讓 nightly 轉紅、notify 開 issue；缺 grype 結果或 KEV feed 無法取得時退出碼 2、nightly 轉紅並由 notify 開 issue（incomplete ≠ pass）。摘要記錄所用 KEV feed 的發布時間，看得出是否用了舊快取。KEV feed 由 `scripts/fetch_kev.py` 取得：CISA 官網 → `cisagov/kev-data` 官方 GitHub 鏡像 → 既有快取（只有 nightly 使用；PR 的 G1 不沿用任何快取，feed 寫在工作區之外，因為工作區的 `.cache/` 與 PR scope 的 Actions cache 都可以由 PR 寫入，#549），逐一檢查 feed 結構，來源與 `dateReleased` 記在 `reports/kev-source.json`；三者皆不可用 → KEV 未知：nightly 富化的 `kev`／`kev_date`／`kev_checked_at` 記 `null` 並附 `kev_status_reason`（未知不是 `false`），G1 的 KEV 控制記 `untested`。`scripts/g1_kev.py` 另外自行判斷 feed 的新鮮度，與比對結果分開記錄（摘要的 `kev_feed_freshness`，#546）：

- **本次從官方來源取得**：`--kev-source` 的來源紀錄是 `status: fetched`、來源是 CISA 官網或 cisagov 官方鏡像、紀錄的 `sha256` 與讀到的 feed 相符、`fetched_at` 在 24 小時內 → 以取得時間算新鮮（`basis: fetched_at`）。CISA 超過 7 天沒更新時，剛下載的就是最新的清單：只在 `notes` 記警示，不讓閘門 `incomplete`。
- **其他情況**（沿用快取、沒有來源紀錄、紀錄讀不到或對不上這份 feed）→ 照舊以 `dateReleased` 判斷（`basis: date_released`）：缺席、無法解析或超過 `fetch_kev.MAX_CACHE_AGE_DAYS`（7 天）→ `incomplete`（退出碼 2）。過期的清單比對不到之後才收錄的 CVE；不能只靠 `fetch_kev.py`，因為鏡像下載成功時它不檢查年齡，步驟失敗時留下的舊檔也還在。

新鮮度與比對結果目前都記在同一個控制（`ASVS5-V15.2`）底下：拆成兩個 coverage 控制需要在 `config/catalogs/` 新增控制 ID，由人另行決定。這一層是 **G1 閘門的 KEV 控制**；nightly 的 EPSS／KEV 富化欄位（`kev`／`kev_date`）是另一層，見 docs/08 §3 的 Score 列。SBOM 保存於 artifact（EU CRA 要求可提供 SBOM 與無已知漏洞證明）。

## 自動化作法

`.github/workflows/pr-gates.yml` 的 G1 job（摘要）：

1. `actions/checkout` → **不安裝**。
2. 計算 diff：`git diff --name-only "$BASE...HEAD"`（不加 pathspec，再由 `g1_slopcheck.py` 挑出 manifest 與規則檔）。
3. 解析新增 / 變更套件 → 四層檢查（同一行程內同（名稱,版本）只查一次，沒有跨次快取；失敗 → `incomplete`）。
4. （規劃，尚未實作：目前 G1 job 不做任何安裝）全通過 → `npm ci --ignore-scripts` / `uv sync`，再對白名單內需要 build 的套件單獨允許 scripts。
5. `scripts/g1_sbom.py`（syft，驗證後併入 `g1-gate.json`）→ grype / trivy → KEV 與 EPSS／KEV 富化（PR 與 nightly 皆執行 `scripts/enrich_cve.py --online`，產出 `reports/enrichment.json`，由 `scripts/build_reports.py --enrichment` 併入 finding；#348）→ SARIF 分別上傳（Code Scanning 分類 `vibesec-g1-grype`／`vibesec-g1-trivy`）。grype 與 trivy 的 SARIF 原樣上傳，規則 ID 保留工具原本的值，沒有加上 `grype:`／`trivy:` 前綴（上傳 Code Scanning 的 SARIF，各工具都是原樣；AGENTS.md 前綴規定的適用範圍見 #432）；trivy 不併入 G1 gate。
6. 寫 `reports/g1-gate.json`（`coverage`：`VS-G1-SLOPSQUAT`、`VS-G1-COOLDOWN`、`VS-G1-INSTALL-HOOK`、`VS-G1-SBOM`；`ASVS5-V15.2` 由 `g1_kev.py` 併入）。整體狀態：coverage 有任何 `untested` 就不得記 `pass`——PyPI 的安裝腳本控制（`VS-G1-INSTALL-HOOK`，#541）依 PyPI JSON API 該版本的非 yanked 發布檔與鎖定檔雜湊判斷：所有發布檔皆為 `bdist_wheel`、含純 Python 3 通用 wheel（`py3-none-any.whl`／`py2.py3-none-any.whl`），或清單以 `--hash=sha256:…` 鎖定且**每一筆**釘選雜湊皆對應 PyPI 非 yanked `bdist_wheel`（`pip install --require-hashes` 不可能回落 `sdist`）→ 安裝時不執行套件程式碼，記 `pass` 並附理由；含 `sdist`（且無通用 wheel 亦未以 wheel-only 雜湊鎖定）或發布檔資訊不明 → 無法判定安裝腳本，記 `untested`、G1 為 `incomplete`（exit 2，`status_reason` 列出未實測的控制）；有 blocking 發現時仍記 `fail`（exit 1），未實測項目寫進 `status_reason`。

本機開發者：`.pre-commit-config.yaml` 掛同一支檢查腳本（跑 `g1_slopcheck.py --staged` 已實作的各層，秒級）。暫存區含 PyPI manifest 且其中有套件含 `sdist`（無通用 wheel）或無法確認僅以 wheel 安裝時，因 `VS-G1-INSTALL-HOOK` 未實測會回 exit 2（incomplete），commit 會被擋下（與 registry 失敗時相同，incomplete ≠ pass）。

掃其他專案（被測專案在本機另一個目錄）：

```bash
python3 scripts/g1_slopcheck.py --target ../MultiAgentBeta \
  --sarif reports/raw/G1/slopcheck.sarif --gate reports/raw/G1/slopcheck-gate.json > reports/raw/G1/slopcheck.json
```

只給 `--target` → 全量掃描目標專案追蹤中（含未追蹤、未被 `.gitignore` 排除的檔案，#568；未追蹤的巢狀 git repo 也走訪，受檢的未追蹤檔列在結果的 `notes`）的所有 manifest 與 agent 規則檔（`scope: full`）；`--changed-files`、`--staged`、`--base`、相對路徑都以目標專案為準。設定、清單與阻擋政策取自本 repo；`blocking-policy.yaml` 的 `exceptions` 只核准給本 repo 路徑，對外部專案不套用。CI（`pr-gates.yml`）以 default branch 的 `_trusted/scripts/g1_slopcheck.py` 掃 PR head（`--target .`），並設定 `VIBESEC_PROJECT_ROOT="$GITHUB_WORKSPACE"`：判定程式與受驗樹分開，但兩者都是本 repo，所以 PR head 不算外部專案。不過 PR 是 diff 範圍（`--changed-files`、`--base`），只檢查本次新增或改版的套件，每筆發現都是本次變更引入的，所以**路徑型例外不套用**，發現維持原本的 tier；`status_reason` 註明「N 筆發現位於例外涵蓋的路徑，但由本次變更引入，例外不套用（diff 範圍）」（#163）。只給 `--target` 的 full 掃描照常套用例外，命中時註明「N 筆命中 blocking-policy 例外（blocking 降為 advisory，發現保留）」。`pnpm-lock.yaml`、`yarn.lock`、`bun.lock`、`bun.lockb`、`Pipfile`、`Pipfile.lock`、`pdm.lock`、`pylock*.toml`、`setup.py`、`setup.cfg` 尚無解析器 → `incomplete` 並列出檔名。`--manifest`／`--rules-file` 指定的檔不存在 → `incomplete`；`--changed-files` 列出的檔不存在時，給了 `--base` 且 base 有這個檔（這次 diff 刪掉）→ 略過並註記，base 也沒有 → `incomplete`。`--staged` 取不到暫存區變更（非 git 目錄、git 失敗）→ `incomplete`（exit 2），不是「沒有變更」。`--staged`、`--changed-files`、`--base` 都記 `scope: diff`。名稱相似度門檻讀 `cooldown.yaml` 的 `similarity.difflib_ratio_min`、`levenshtein_max`、`min_name_length`。

**支援的生態系**：快篩的三個控制（`VS-G1-SLOPSQUAT`、`VS-G1-COOLDOWN`、`VS-G1-INSTALL-HOOK`）只支援 npm 與 PyPI。其他生態系的慣例清單檔屬於**不支援的生態系清單**（#316），其中的套件沒有被檢查 → 三個控制記 `untested`、G1 `incomplete`（exit 2），`status_reason` 依路徑排序列出生態系與檔案，例如「生態系尚未支援，其中的套件未檢查：rust（Cargo.toml）、go（go.mod）」。只比對檔名、不看內容，子目錄裡的同名檔也算：Go `go.mod`／`go.sum`、Rust `Cargo.toml`／`Cargo.lock`、Maven `pom.xml`、Gradle `build.gradle`／`build.gradle.kts`、Ruby `Gemfile`／`Gemfile.lock`、PHP `composer.json`／`composer.lock`、NuGet `*.csproj`／`packages.config`／`Directory.Packages.props`、Deno `deno.json`／`deno.jsonc`、Elixir `mix.exs`、Swift `Package.swift`、Dart `pubspec.yaml`、Conda `environment.yml`／`environment.yaml`（清單在 `scripts/g1_manifests.py` 的 `UNSUPPORTED_ECOSYSTEMS`）。混合專案的 npm／PyPI 清單照常逐一檢查，有 blocking 發現時 G1 仍是 `fail`。SBOM 產生與漏洞掃描（syft、grype、trivy）本來就支援這些生態系，不受影響；SBOM 核對（`g1_sbom.py`）看同一份清單，含這些檔案時記 `incomplete`（#398），以後支援某個生態系時，快篩與 SBOM 核對同時改變。npm／PyPI 套件寫在非慣例檔案（`Dockerfile`、`install.sh`、`reqs.txt` 等），見 #397。

**沒有清單時**：
- **full 掃描**（只給 `--target`）時，受驗樹沒有任何已知清單（有解析器、無解析器、不支援的生態系三類都沒有），而且規則檔也沒有提到任何套件（實際檢查的套件數為 0；規則檔樣式含 `**/*.md`，所以只有 `README.md` 也算）→ 三個控制記 `not_applicable`，理由是「受驗樹沒有任何已知的相依清單」，不記 `pass`。規則檔提到套件時照常檢查。有其他未完成原因時仍記 `untested`。
- **diff 模式**（`--changed-files`、`--staged`、`--base`）時，這次變更沒有改到清單或規則檔 → 三個控制記 `pass`，意思是「這次變更沒有引入新的相依」。受驗樹整體的狀況要另外跑 full 掃描才看得到；目前沒有排程跑 full 掃描（`nightly-full.yml` 沒有呼叫 `g1_slopcheck.py`），只能手動執行。這次變更改到不支援的生態系清單 → `incomplete`。

`package-lock.json`（lockfileVersion 1–3）逐筆解析（別名取實名、略過 workspace 連結）：每個條目都做 registry 存在性、冷卻期、安裝 hook、週下載與黑名單；名稱相似度只做**直接相依**（根目錄與 workspace 宣告的相依；v1 取同目錄 `package.json`），間接相依的名稱由上游決定、不是開發者或 AI 打出來的。`requirements*.txt` 鎖定檔（pip-compile、uv export）沒有直接／間接的標記，改以 PyPI 該版本的 `requires_dist` 推得：同檔其他套件宣告為相依者視為間接相依（自己需要自己不算）；查不到 `requires_dist` 就照直接相依比對，不會少查。`resolved` 不在 npm registry（git、file、tarball URL、私有 registry）或版本不是 semver 的條目無法以 registry 驗證 → `incomplete` 並列出。`uv.lock`／`poetry.lock` 中 git、url、本地封存檔或非 pypi.org 的 registry／index 來源的條目同樣不查公開 PyPI，記 `incomplete` 並列出（本地專案 editable／virtual／directory 略過）。requirements 檔的 `-r`／`--requirement` 引入檔（路徑相對於引入它的檔案，可為 `.in`）遞迴解析，其中的套件照常檢查；引入檔不存在、超出目標專案、含環境變數或循環引入 → `incomplete` 並列出；循環只看目前遞迴路徑上的祖先，鑽石型引入（`a.txt` 與 `b.txt` 都引入 `common.txt`）照常展開、套件去重（#311）。套件來源不是公開 PyPI 的選項——`-i`／`--index-url` 指向 pypi.org 以外、任何 `--extra-index-url`（相依混淆的典型入口）、`-f`／`--find-links`、`--no-index`——同樣記 `incomplete`：registry 檢查查的是 PyPI，不代表實際安裝的套件。`-c`／`--constraint` 只限制版本不安裝套件，與 `--hash`、`--pre` 等選項一樣略過。鎖定版本不在 registry 發布紀錄（PyPI 先依 PEP 440 比對，`==2.32` 即 `2.32.0`）、發布時間不明、npm 週下載量查不到 → 冷卻期／安裝 hook／週下載沒查到，記 `incomplete`。同一個（名稱, 版本）只查一次，registry 以 8 個並行查詢；連線中斷、傳輸截斷、逾時、429、5xx 重試 2 次（404 不重試），仍失敗 → `incomplete`。

**文字解碼與讀檔失敗**（#311）：清單、`-r` 引入檔與規則檔共用 `g1_manifests.read_text`，支援 UTF-8、UTF-8 BOM 與含 BOM 的 UTF-16 LE／BE（例如 Windows PowerShell 產出的 `requirements.txt`）。讀檔失敗（權限不足、同名目錄、損壞的 symlink）、無法解碼（非 UTF-8 的亂碼）或解碼後含 NUL（無 BOM 的 UTF-16、二進位檔）→ 清單記入無法解析、規則檔記未完成原因，快篩與 SBOM 核對都是 `incomplete`；不再以 `errors="ignore"` 丟掉位元組後照常判定。v1 `package-lock.json` 旁的 `package.json` 讀不到時，全部條目從嚴視為直接相依。

**`pyproject.toml` 與 `package.json` 的其他欄位**（#312）：
- `pyproject.toml` 另檢查 `[build-system].requires`（`pip install .` 先安裝的建置相依，例如 `examples/vulnapp` 的 `hatchling`）、`[tool.uv]` 的 `dev-dependencies` 與 `override-dependencies`；`constraint-dependencies`、`build-constraint-dependencies` 只限制版本、不安裝，比照 `-c` 略過。這些欄位型別不對（不是字串陣列、表格不是表格）→ `incomplete`，不當成沒有相依。
- 套件來源不是公開 PyPI → `incomplete` 並列出：`[[tool.poetry.source]]` 的 `url`、Poetry 相依指定的 `source` 不是公開 PyPI 或沒有宣告；`[tool.uv.sources]` 中 `git`／`url`／`path`，或 `index` 指向非公開 PyPI 或沒有宣告的 index（`workspace = true` 是專案自己的套件，略過）；`[[tool.uv.index]]` 的 `url` 不是公開 PyPI；`[tool.uv]` 的 `index-url` 不是公開 PyPI、任何 `extra-index-url`、`find-links`，或 `no-index = true`。
- `package.json` 另檢查 `overrides`（可巢狀；`"."` 是父層套件本身的版本；`"$pkg"` 引用已宣告的根相依時不重複檢查）、`resolutions`（`pkg`、`a/**/pkg`、`a/@scope/pkg` 取目標套件實名）與 `bundleDependencies`／`bundledDependencies`（`true` 略過，字串陣列的套件以最新版檢查）。版本規格照 `dependencies` 的規則判定（git／URL／本地路徑記 `incomplete`）；欄位型別或套件名稱不合法 → `incomplete`。

## 工具與設定檔

| 工具 | 用途 | 設定 |
|---|---|---|
| 自製檢查（harness G1 步驟） | 四層防禦 | `config/slopsquat/*.yaml`、`*.txt` |
| syft | SBOM（固定 CycloneDX JSON） | `scripts/g1_sbom.py` |
| grype | SBOM 比對 NVD / GHSA | `grype sbom:…` |
| trivy | 漏洞 + 祕密 + IaC + K8s；2026 預設首選（Apache-2.0） | `trivy sbom` / `trivy fs`（PR 階段 `trivy fs` 的 SARIF 僅上傳 Code Scanning 作為證據，未併入 G1／G3 gate 裁決；G1 漏洞裁決由 grype→KEV 驅動） |
| Socket / DevSentinel（可選） | 行為分析、幻覺套件 | API token 放 repo secret |
| SlopCheck / SlopScan（可選） | Markdown、.cursorrules、AGENTS.md 掃描 | — |
| FIRST EPSS、CISA KEV | 加值 | URL 寫在程式裡（見表下說明） |

工具固定為 syft、grype、trivy；KEV 與 EPSS 富化在 PR 與 nightly 都由 `scripts/enrich_cve.py`（`schemas/enrichment.schema.json`，預設離線 `skipped`，傳 `--online` 才經 `scripts/https_only.py` 批次查詢 FIRST EPSS；#348）執行（以前 `vibesec.yaml` 的 `tools`、`sbom_format`、`enrich` 沒有讀取者，#386 刪除）。EPSS 的 URL 寫在 `scripts/enrich_cve.py` 的 `FIRST_EPSS_URL`，KEV 的來源寫在 `scripts/fetch_kev.py` 的 `SOURCES`。`cooldown.yaml` 的 `sbom.enrich` 沒有讀取者，改它不會生效。

## 阻擋政策

| 規則 | 層級 | CWE |
|---|---|---|
| `vibesec.g1.hallucinated-package`（不存在 / 相似度 / 黑名單 block） | blocking | CWE-1357 |
| `vibesec.g1.cooldown-violation` | blocking | CWE-1357 |
| `vibesec.g1.postinstall-egress` | blocking | CWE-506 |
| `vibesec.g1.rules-file-unknown-package` | blocking | CWE-1357 |
| `vibesec.g1.low-download-package` | advisory（升 blocking 的邏輯尚未實作） | CWE-1357 |
| `vibesec.g1.vulnerable-dependency`（`scripts/g1_kev.py` 由 grype 結果產生；KEV 以外的已知漏洞，CVSS 原樣分欄、EPSS 另記） | advisory；KEV 命中改發 `vibesec.g1.kev-hit`（blocking） | CWE-1395 |
| `vibesec.g1.unmaintained-dependency`（nightly `scripts/g1_maintenance.py`：SBOM 套件查 deps.dev，所用版本 deprecated 或最新版發布超過 `unmaintained_days`（預設 730）天；查詢失敗、查無或資料不足的套件再查最多 2 輪（#582），仍無法判定 → incomplete；PyPI 的 PEP 440 本地版本（如 `torch 2.14.0+cpu`）在 deps.dev 查不到時以公開版本（`2.14.0`）判定，公開版本也查無仍 incomplete；本 repo 自身專案與 GitHub Actions 列 not_applicable） | advisory | CWE-1104 |
| `vibesec.g1.sbom-missing-provenance`（nightly 以 `actions/attest-build-provenance` 為 SBOM 簽發 SLSA provenance，`scripts/g1_provenance.py` 以 `gh attestation verify --signer-workflow … --source-ref refs/heads/main --deny-self-hosted-runners` 驗證存在、簽章有效、由本 repo 的 nightly-full 在 main 上以 GitHub 代管的 runner 簽發（簽章 job 也只在 main 執行，#509）；缺 SBOM／gh、權限或網路錯誤 → incomplete） | advisory | CWE-1357 |
| `vibesec.g1.sbom-incomplete`（`scripts/g1_sbom.py`：鎖定檔釘選的套件不在 CycloneDX SBOM；一個鎖定檔一筆） | advisory | 無（MITRE CWE 沒有對應類別，見 cwe-map 的 notes） |
| 無 lockfile / Registry API 失敗 | （無 lockfile 判定尚未實作）/ `incomplete` | — |
| G1 設定缺席或壞掉：`vibesec.yaml`、`config/slopsquat/cooldown.yaml`、`blacklist.yaml`（缺席、無法解析、缺 PyYAML、最上層型別不符），`popular-npm.txt`、`popular-pypi.txt`（缺席或無法讀取） | `incomplete`（`incomplete_checks` 列出檔名；以前退回內建門檻、空的黑名單／熱門清單／安裝腳本樣式而照樣 pass）。`allowlist.yaml` 與 blocking-policy 的例外壞掉只會更嚴（不放行），不在此列 | — |

正式判定以 `config/policy/blocking-policy.yaml` 為準。

### 套件例外：`config/slopsquat/allowlist.yaml`

`scripts/g1_slopcheck.py` 的 `load_allowlist()` 讀 `entries`，只採用合規且未過期的條目；其餘忽略並列在輸出的 `ignored_allowlist` 與 gate `status_reason`（fail closed）。

| 欄位 | 規則 |
|---|---|
| `package`、`approved_by`、`expires`、`reason`、`bypass` | 必填；`expires` 為 `YYYY-MM-DD`，過期即失效 |
| `ecosystem` | `npm` / `pypi`；省略＝所有生態系。名稱比對同第 2 層（PyPI 依 PEP 503） |
| `version` | 省略／`null`＝所有版本；精確版本（`2.32.5`、`==2.32.5`）；或全部須成立的比較式（`>=2.0.0 <3.0.0`、`>=2,<3`）。`^`、`~`、`x`、`\|\|` 不接受（條目忽略）；預發布版本不落在範圍內 |
| `bypass` | 只能是 `registry_health`（registry 查無）、`low_download`、`cooldown`、`blacklist`、`similarity`（名稱相似度）。**安裝 hook（`postinstall-egress`）與 KEV 不可放行**，寫了整筆忽略 |

套用方式：allowlist 內的套件仍做全部檢查（安裝 hook 照查）；某筆發現的檢查在條目的 `bypass` 內且版本相符 → blocking 降為 advisory，發現保留並附 `allowlist`（核准人、到期日、ticket、理由），同 blocking-policy 的 `exceptions`。allowlist 以套件為單位、不綁路徑，`--target` 掃其他專案時同樣適用。

## 對應控制（ASVS、CWE、LLM Top 10、MAESTRO）

| 類型 | ID |
|---|---|
| ASVS 5.0（節層級，自編；V15 為 vibesec-extension） | `ASVS5-V15.2` 安全架構與相依性 |
| vibesec | `VS-G1-SLOPSQUAT`、`VS-G1-COOLDOWN`、`VS-G1-INSTALL-HOOK`、`VS-G1-SBOM` |
| CWE | `CWE-1357`、`CWE-829`、`CWE-506`、`CWE-1395`、`CWE-1104` |
| LLM Top 10 2025 | `LLM03:2025` Supply Chain、`LLM09:2025` Misinformation（幻覺） |
| MAESTRO | `MAESTRO-L1`（幻覺）、`MAESTRO-L7`（生態系蠕蟲、Rules File） |

## 驗證方式

1. **正例 / 反例（`evals/cases/g1/`）**，主要案例：
   - `g1-slopsquat-pos-01`：npm 清單新增 `axois` → `vibesec.g1.hallucinated-package`（blocking）；`g1-slopsquat-neg-01`：常見且健康的套件放行；`g1-slopsquat-neg-02`：短名只差兩個字母的真套件不判 typosquat。
   - `g1-slopsquat-pos-02`：PyPI 清單新增黑名單上的 `huggingface-cli` → `vibesec.g1.hallucinated-package`（blocking）。
   - `g1-cooldown-pos-01`：6 小時前發布的版本 → `vibesec.g1.cooldown-violation`（blocking）；`g1-cooldown-neg-01`：已過冷卻期的版本放行。
   - `g1-installfile-pos-01`：Dockerfile 以 `\` 續行安裝 PyPI 查無的套件 → `vibesec.g1.hallucinated-package`（blocking）；`g1-installfile-neg-01`：`-r requirements.txt` 的值不當成套件，不判（#397）。
   - `g1-rulesfile-pos-01`：`.cursorrules` 指示以 pip 安裝 PyPI 查無的套件 → `vibesec.g1.rules-file-unknown-package`（blocking）；`g1-rulesfile-neg-01`：要求安裝真實存在的熱門套件，不判。案例描述刻意不寫成可執行指令，避免文件本身被規則檔掃描命中或被 AI 助手照做。
   - 其餘案例涵蓋週下載量（`g1-lowdl-*`）、KEV 與已知漏洞（`g1-kev-*`、`g1-vulndep-*`）、registry 逾時（`g1-slopsquat-incomplete-01`）、不支援的生態系（`g1-unsupported-incomplete-01`）與沒有清單（`g1-nomanifest-na-01`）。
   - allowlist 放行沒有評測案例，由 `tests/test_g1_screen.py` 測試。
2. **安裝鉤子**：`g1-postinstall-pos-01` 的 `package.json` postinstall 是 `curl … | sh` → `vibesec.g1.postinstall-egress`（blocking）；`g1-postinstall-neg-01` 只做本地編譯，不判。
3. **Registry 失敗模擬**：封鎖 `registry.npmjs.org` → G1 `incomplete`，summary 顯示紅字而非綠勾。設定檔缺席或壞掉的各種情況（含對照組）在 `python3 scripts/g1_slopcheck.py selftest` 逐一驗證為 `incomplete`。
4. **SBOM 可重現且完整**：同一 commit 兩次產出的 CycloneDX `components[]` 集合相同（忽略 timestamp / serialNumber），且鎖定檔釘選的套件都在 SBOM。PR 與本機每次執行 `scripts/g1_sbom.py` 都檢查，nightly 的 SBOM 沒有（見「通過後：SBOM 與漏洞加值」）。`python3 scripts/g1_sbom.py selftest` 涵蓋可重現、格式、缺漏、只讀 commit 與無解析器鎖定檔等案例。
5. **分欄不混算**：抽查 finding：`cvss_score` 與 `epss` 各自存在，`priority` 由政策表決定而非乘積。
6. **時效**：PR 階段 G1 wall-clock < 3 分鐘（快取命中時 < 60 秒）。
