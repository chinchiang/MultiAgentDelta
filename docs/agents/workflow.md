[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# Agent 工作流程：實作 ticket、開 PR、合併

實作任何 ticket（`/mattpocock-skills:implement`）時依本檔執行。規則以 `AGENTS.md` 為準，本檔只寫流程、判準與容易踩的坑。

## 每張 ticket 的步驟

0. **準備 main 的 worktree**：`git fetch -q origin && git worktree add /tmp/wt-main origin/main`。第 3、4、5、7 步都用這份 `origin/main`；第 9 步合併後移除（`git worktree remove /tmp/wt-main`）。
1. **TDD**：先寫測試，確認是**紅燈**。紅燈要是回報 FAIL，不是崩潰。測試注入見下方「容易踩的坑」。
2. **突變測試**：對每條新檢查各做一個突變，確認突變真的套用了（diff 非空），而且 selftest 回報 FAIL，不是崩潰。突變和 mode 切換都在 `/tmp/wt-main`、另一個 worktree 或受信任樹副本（`vibesec_policy.tree_copy`）裡做，追蹤中的檔案（例如 `vibesec.yaml`）保持原樣。
3. **worktree 比對**：用同一組情境分別跑 `/tmp/wt-main` 和分支，逐項比對輸出與退出碼。比對前要正規化時間戳、SHA、暫存路徑、duration。完成條件是兩邊一致，或每項差異都在 PR 列為預期的變更；兩邊同時拋例外，或同時沒有產出，不算一致。
4. **評測逐案比對**：在同一台機器、用同一組參數，分別在 `/tmp/wt-main` 和分支各跑一次 `run_evals`，再用 `compare_evals.py` 比對，必須 exit 0（見「判準」）。動到 G5、G6 或 workflow 時，接 vulnapp 的版本也要再比對一次（拿掉 `--no-target`）。
5. **validate**：`python3 -I scripts/ci_validate.py --trusted /tmp/wt-main` 必須退出碼 0，也就是 CI 的三次 validate 都 0 個錯誤：PR 版、受信任樹版驗受驗樹（PR head；抓版本錯開，#207、#235）、mode 改成 enforce 的副本（#223）。第 1、3 次在 repo-validate job；第 2 次在獨立的 repo-validate-trusted job（check 名稱「受信任驗證（default branch 的 validate.py 驗 PR head）」），那個 job 不執行 PR 的任何程式（#508）。副本只含 git 追蹤的檔案與尚未 git add 的新檔（加上 `.git`），和 CI checkout 出來的樹一致。validate 會自動執行所有 `scripts/*.py` 的 selftest，不必另外跑迴圈。第 2 次設 `VIBESEC_VALIDATE_NO_TARGET_CODE=1`、以 `python3 -I` 執行，不跑受驗樹的 selftest 與 `tests/` 的 unittest（由第 1、3 次執行），其餘檢查照常，含「不得刪掉 selftest／測試」的比對（#508；取代 #441 的做法）。退出碼 2 代表無法判定，不算通過（#238）。
6. **code review**：`/mattpocock-skills:code-review`。Standards、Spec 兩個 sub-agent 平行執行，結果分兩軸彙整，每軸各寫一句最嚴重的問題。完成條件是兩軸的每項意見都已修正，或在 PR 寫明不改的理由。修正之後，重跑第 2、5 步。
7. **本機 gitleaks**：必須沒有發現。
   ```bash
   "$(python3 -I scripts/fetch_gitleaks.py)" git --config /tmp/wt-main/config/gitleaks.toml \
     --gitleaks-ignore-path /tmp/wt-main/.gitleaksignore --ignore-gitleaks-allow \
     --log-opts="--text --diff-merges=remerge origin/main..HEAD" --no-banner --redact .
   ```
   - 旗標要與 `pr-gates.yml` 的 G2 step（`id: gitleaks`）一致，`validate.py` 會檢查（#366）；`--log-opts` 也要帶 `--diff-merges=remerge`，否則只出現在 merge commit 的內容（解衝突時加進去的金鑰）看不到（#548）。設定與忽略清單取自 `/tmp/wt-main`（main），跟 PR CI 一致：CI 的設定讀 `_trusted/config/gitleaks.toml`，`.gitleaksignore` 也由受信任 action 換成 default branch 的版本；PR 自己改了 `gitleaks.toml` 也照 main 的版本掃。以前沒帶 `--config`，只套用內建規則：本機 no leaks found，CI 的 G2 卻被 `config/gitleaks.toml` 的規則判成 fail（PR #360）。
   - 發現如果已經進入分支歷史，只加一個修正 commit 不夠：PR CI 掃的是整段 commit 範圍。先 squash 成不含發現的 commit，再以 `--force-with-lease` 推送。
   - `fetch_gitleaks.py` 照 nightly 釘選的版本與 SHA-256 取得並快取 gitleaks，退出碼 2 代表沒拿到經驗證的 binary，不能略過這一步（#241）。
8. **開 PR、等 CI**：CI 跑完後用 `compare_ci.py` 和最近一個合併的 PR 比對（見「判準」）。
9. **維護者說了才合併**：`gh pr merge <n> --squash --delete-branch --match-head-commit <sha>`。`<sha>` 要給完整 40 碼，短 SHA 會被 GitHub 拒絕（`Could not coerce value ... to GitObjectID`）。

其他規則：
- spec 沒涵蓋、而且會影響不變欄位（status、status_reason、findings_count、coverage、退出碼）的地方，先問維護者，附上推薦答案，並把決定寫回 issue 留言。
- PR 要逐項列出「變嚴」的變動（放寬見 AGENTS.md 規則 1）。
- 對外的動作要先問，例如觸發 staging-blackbox、改 issue 標籤。PR 合併、issue 關閉之後，如果 issue 仍掛著 `needs-triage`，先問要不要拿掉。
- commit、PR、issue 都用正體中文；結尾的 attribution 依 harness 的指示。
- 在看不到主機檔案的隔離容器裡工作（`c-claude`，#701）：見 [c-claude-container.md](c-claude-container.md)。
- 新一輪 architecture review 的流程：`improve-codebase-architecture` → `grilling`（一輪問完當下所有能問的題目，每題附推薦答案）→ `to-spec`（父 issue，標 `ready-for-agent`）→ `to-tickets`（GitHub 原生 sub-issue，加上阻擋關係）→ 依序對每張 ticket 執行 `implement`。

## 判準

### 評測：逐案和 main 相同

```bash
(cd /tmp/wt-main && python3 scripts/run_evals.py --no-network --no-target --baseline evals/baseline.yaml --json /tmp/ev-main.json --md /dev/null)
python3 scripts/run_evals.py --no-network --no-target --baseline evals/baseline.yaml --json /tmp/ev-branch.json --md /dev/null
python3 scripts/compare_evals.py /tmp/ev-main.json /tmp/ev-branch.json   # 0 逐案相同、1 有差異、2 無法比對、4 用法錯誤
```

- 判準是 `compare_evals.py` exit 0，不是絕對數字。
- PR 的 CI 另有「評測（離線子集，與 main 逐案比對）」job（#512）：以 main 的 `run_evals.py`、案例與 baseline 跑 PR head，用 `compare_evals.py --allow-new` 比對，既有案例的判定改變就失敗、新增案例只列出。它只跑 `--no-network --no-target`，需要網路或靶場的案例沒有驗到，所以不取代本機這一步。改到 `run_evals.py` 呼叫的腳本介面時，新介面要先以 prefactor PR 進 main（見「版本錯開」）。
- `compare_evals.py` 逐欄完全比對、不正規化；評測輸出的可重現性由 `run_evals` 負責。整合層情境在隨機埠啟動的本機服務（G5 的 stub、canary，G1 的 proxy），位址在寫進案例列之前就換成 `<評測 stub>` 這類固定的佔位字串，所以同一份程式連跑兩次是逐案相同（#476）。出現每次執行都不同的值時，要修 `run_evals`，不是在比對時忽略。
- `evals/baseline.yaml` 是 nightly 完整環境的契約。本機缺工具時，`run_evals --baseline` 一定會報退步、exit 1，這是正常的。
- 兩邊全部都是 untested 時，比對結果也會是逐案相同，但這只代表環境沒有跑到那些案例。被比對的閘門要有實際執行的案例（summary 的 `executed` 大於 0）。
- run_evals 會讀這些工具：`VIBESEC_GITLEAKS` 或 PATH 上的 `gitleaks`、`VIBESEC_CHECKOV` 或 PATH 上的 `checkov`，以及 PATH 上的 `semgrep`、`docker`、`uv`、`git`。缺的工具會讓對應的案例變成 untested。
- **gitleaks**：版本和 SHA-256 要與 `.github/workflows/nightly-full.yml` 的 `GITLEAKS_VERSION`、`GITLEAKS_SHA256` 相同。用 `export VIBESEC_GITLEAKS="$(python3 -I scripts/fetch_gitleaks.py)"`：它從 nightly 讀出釘選值，下載後先核對雜湊才解壓縮，快取在 `$XDG_CACHE_HOME/vibesec/`（預設 `~/.cache/vibesec/`），第二次起不再下載。

參考值（2026-12-01，154 個案例；本機有 gitleaks 8.28.0（`VIBESEC_GITLEAKS`）、`uv`、`docker`，沒有 semgrep、syft、grype、checkov；沒設 `VIBESEC_GITLEAKS` 時，G2 的 7 個案例會變成 untested）：

| 參數 | TP | TN | STATUS_OK | untested |
| --- | --- | --- | --- | --- |
| `--no-network --no-target` | 31 | 27 | 9 | 87 |
| `--no-network`（接 vulnapp） | 51 | 46 | 9 | 48 |

另一組參考值（2026-12-18，197 個案例；本機另有 semgrep 1.179.0，其餘同上）：`--no-network --no-target` 為 TP 70、TN 59、STATUS_OK 9、untested 59。

數字對不上時，先比對工具組合，再懷疑程式。

### CI：和最近一個合併的 PR 相同

```bash
base=$(gh pr list --state merged --limit 1 --json number --jq '.[0].number')
python3 -I scripts/compare_ci.py <PR> --baseline "$base"   # 0 只有預期內差異、1 有需要說明的差異、2 無法比對、4 用法錯誤
```

- `compare_ci.py` 只讀 GitHub API，一次輸出 check（各狀態數量、差異、不是 workflow 產生的 check 及其來源）、閘門表格、G1（已知漏洞、KEV 命中、slopcheck 是否略過，以及當天 main 的 nightly）、假設判定（shadow 下 enforce 會怎麼判，#334）、三次 validate 的錯誤與警告（repo-validate 與 repo-validate-trusted 兩個 job；#508 之前的 run 只有前者，照樣讀得出三次），最後把差異分成「預期內」與「需要說明」（#240）。輸出可以直接貼到對話或 PR 留言。
- 需要 `gh >= 2.97.0`（讀取 job log 用到 `gh api --allow-escape-sequences`，該旗標於 `gh 2.97.0` 新增）；版本不足或無法判讀時，`compare_ci.py` 會在啟動時提示升級並以退出碼 2 結束（#274）。
- 預期內只有五種：Dependabot 的 `.github/dependabot.yml` 設定驗證 check（PR 改到該檔時 GitHub 才建立）；`pr-base-changed.yml` 的「目標分支一致性」check 的有無或次數不同（依 PR 的事件次數產生，#368；它是 failure 時照實列出）；G1 已知漏洞筆數和當天 nightly 相同；G1 的 allowlist 句只出現在 slopcheck 有掃描的那一邊；假設判定只出現在 PR（基準在 #334 之前），或只出現在基準而 PR 已是 enforce。其餘差異都要在 PR 逐項說明是哪個改動造成的。
- 退出碼 2 代表無法比對，不算通過：PR 的 check 或 workflow run 還沒結束（CI 未完成，腳本不比對、也不輪詢，用背景等待 CI 跑完再執行）、找不到 run 或 job、log 缺少需要的行、`gh` 版本過舊或失敗。
- shadow 下 blocking 發現也是綠燈，所以一定要看表格的比對結果，不能只看 check 的顏色。

參考值（2026-10-17）：15 pass／5 skipping；#368 起多了「目標分支一致性」，所以是 16 pass／5 skipping。各列由誰決定：

| 閘門 | 狀態 | blocking／advisory | 由誰決定 |
| --- | --- | --- | --- |
| G1 | `pass` | 0／當天 nightly 的筆數 | advisory 是 grype 的已知漏洞（非 KEV），其中包含 #128（遞移相依被上游卡住）；漏洞資料庫每天更新，筆數跟著變，所以以當天（UTC）main 的 nightly 為準（`compare_ci.py` 會一併取得），不和最近合併的 PR 比。PR 改到相依清單或規則檔（含 `*.md`）時，G1 的 slopcheck 才會掃描，這時會多出一句「忽略的 allowlist 條目：requests…已過期」，見 #210 |
| G2 | `pass` | 0／0 | |
| G3 | `pass` | 0／0 | PR 改到 semgrep 無法剖析的檔案時是 `incomplete`（blocking 0；G3 不在 `incomplete_gate_is_blocking_in_enforce`，enforce 下也不擋）。原因是工具剖析失敗：semgrep 1.179 遇到部分含中文的 workflow 與 YAML 會剖析失敗（#457、#461），warning 以上的執行通知一律算未完成（#456）。哪些檔案會這樣，看 summary log 的「工具通知清單」，或 main nightly 的 semgrep job log。`compare_ci` 會把 PR 的清單和 main nightly 的全量清單比對（以種類、規則、檔案計則數）：全部在 nightly 裡就歸為預期內；G3 列的差異只來自這些工具剖析失敗時，那一列也歸為預期內；多出來的逐筆列為需要說明；PR 或 nightly 的清單讀不到時 exit 2 |
| G4 | `incomplete` | 0／0 | CI 不跑 LLM 審查；enforce 下也不擋，見 #215 |

## 容易踩的坑

- 核准或撤回 review 後，G4 重判只更新留言。如需更新必要檢查 VibeSec Summary，請重跑該 PR 的完整 pr-gates 工作流程。
- 升級映像時，從官方 registry 核對 manifest 的 SHA-256，更新 workflow 的 digest。Checkov 與 `requirements-evals.in` 同版，ZAP 同步更新 `scripts/run_evals.py`。重跑 `tests/test_supply_workflows.py` 與逐案比對。

- **版本錯開**：PR CI 用的是 PR head 的 workflow 和 action，呼叫的卻是 `_trusted/`（main）的腳本。action 或 workflow 會用到的新 module 或函式，要先用 prefactor PR 合進 main（#207）。validate 層面的版本錯開（受信任樹的檢查不認得 PR 的新檔案），第 5 步的 `ci_validate.py` 在本機就會抓到（#235、#238）。
- **CodeQL 名稱規則**：CodeQL 會把名稱含 `trusted`、`secret`、`key` 的函式回傳值當成敏感資料（#208）。遇到時，把函式改名。
- **gitleaks 誤判成串的識別碼**：程式裡成串以引號括起的識別碼或檔名，會被 gitleaks 的 `generic-api-key` 判成祕密，G2 變成 `fail`。實例有工具別名表（`"api-…": "較長的識別碼字串"`）和舊版 `validate.py` 的 selftest 檔名清單。寫法有兩種：比照 `scripts/gate_verdict.py` 的 `TOOL_ALIASES`，把前綴另存成變數再串接；或者不寫死清單，改由程式推導，例如 `validate.py` 現在自動偵測有 selftest 的腳本。這種誤報一旦進了 main，就會永遠留在 git 歷史裡，nightly 的全歷史掃描每晚都會失敗，只能由 owner 在 `.gitleaksignore` 加指紋（#139；2026-10-12、10-13 各發生一次，見 `.gitleaksignore` 的說明）。推送前見第 7 步。
- **Checkov 卡住**：Checkov 的 check run 偶爾會卡在 `in_progress`，但 SARIF 其實已經收到。close 再 reopen PR（或 push 新 commit）重跑整個 workflow 就會恢復；不要只重跑 G3 IaC 那個 job（見下一條）。
- **重跑 CI**：要重跑時，close 再 reopen PR，或 push 一個新 commit，讓整個 workflow 重跑。**不要**只重跑單一 job（`gh run rerun --job`、UI 的「Re-run this job」）：新的嘗試會再上傳一份同名的 artifact，上一次嘗試的那份仍然保留，下載端可能讀到舊的結果（artifact ID 不保證隨時間遞增）。所以會下載 artifact 的 job 先以 `scripts/artifact_guard.py plan` 檢查同名份數，同名多份時不採用任何一份，依賴它的閘門記 `incomplete`（#478）。
- **mode**：規則見 ADR 0002。workflow 步驟讀 mode 會被 `ci_invariants.step_mode_decisions` 擋下（#209）；action 輸出 mode 會被 `ci_invariants.action_mode_reader_problems` 擋下（#220）。
- **verdict 的 pending**：verdict 只把 `untested` 當成未完成；`pending` 是「待併入」，要到 `finalize` 才會被視同未實測（#213）。
- **測試注入**：用 `vibesec_policy` 的 `temp_policy_root`、`broken_policy_root`、`modeless_policy_root`、`mode_policy_root(line)`、`tree_copy(line)`、`set_mode_line`、`write_policy_key`，或 `sarif_gate.main_with_policy`。G1 的四個 producer 都有 `check_run(args, **deps)` 工廠，再 `.execute(policy_root=…)`（#246）：維護狀態的 deps.dev 用 `fetch=` 或 `transport=`、來源證明的 `gh` 用 `verify=` 注入；SBOM 的 syft 用 `VIBESEC_SYFT` 指向假的 syft 腳本；KEV 的輸入都是檔案，沒有外部依賴。閘門的命令列參數維持不變。
- **審查包的指紋金鑰**：`review_packet.py` 以 HMAC-SHA256 計算遮罩的指紋，金鑰依序取自 `VIBESEC_FINGERPRINT_KEY`、`~/.config/vibesec/fingerprint-key`（沒有就在第一次執行時建立，權限 0600，不放進 repo）；兩者都拿不到、短於 32 bytes，或金鑰檔的權限比 0600 寬，就不產生審查包（exit 2）。要讓不同機器產生的指紋一致，就在各處設定同一個 `VIBESEC_FINGERPRINT_KEY`。同一把金鑰也用來封審查包的來源標記（`scripts/vibesec_provenance.py`，#329、ADR 0004）：`prepare_comparison.py` 封評測審查包、`review_provider.py` 驗證標記時都要用到它，但這兩支拿不到金鑰時就停止，不會自己建立（只有 `review_packet.py` 會）。selftest 一律注入金鑰與 `HOME`（`environ` 參數，或 `VIBESEC_FINGERPRINT_KEY` 加暫存目錄的 `HOME`），不碰真的家目錄（#230）。
- **`python3 -I`**：g4_static 和 action 都以 `-I` 執行，import 一定要放在 `sys.path.insert` 之後。
- **ID 掃描**：`validate.py` 會掃 scripts 裡的 `vibesec.gN.*`、`VS-G*-*`，測試資料也一樣，所以要用目錄裡存在的 ID。
- **不變式會掃到註解**：`step_mode_decisions` 會略過 bash 的註解行，其他不變式不一定。註解裡改寫說法，避開被禁止的字樣。
- **雙語**：只有雙語集合（見 AGENTS.md「文件語言」）要中英兩段一起改；改 `AGENTS.md` 時要同步改英文譯本 `docs/agents/rules.en.md`；其他文件只寫正體中文。`validate.py` 會檢查集合內的錨點、切換連結與標題結構，以及譯本與 `AGENTS.md` 的標題結構（`scripts/bilingual.py`），句子是否逐一對應要靠 review。
- **在 worktree 裡跑 validate**：受驗樹是 git worktree（`.git` 是檔案）時，enforce 副本改用 `git clone --local --no-hardlinks` 建一份獨立的 `.git`，HEAD、index 與受驗樹相同，副本裡的 git 操作不會改到原 worktree。所以第 5 步可以直接在 worktree 裡執行（#339）。
- **selftest 的 mode**：selftest 用 `tree_copy("mode: …")` 固定 mode，不依賴 repo 目前的 `vibesec.yaml`。CI 的 repo-validate 會在 mode 改為 enforce 的副本裡再跑一次 validate，依賴 repo mode 的 selftest 在 PR 階段就會失敗（#223）。
- **改 PR 的目標分支**：`pr-gates` 不監聽 `edited`，只改 PR 的標題或內文不會重跑（#368）。改了目標分支時，`pr-base-changed.yml` 的「目標分支一致性」check 會變紅：pr-gates 的結果是依舊的 base 算的，已經作廢。請 close 再 reopen 這個 PR，或 push 一個新 commit 來重跑；`gh run rerun` 會沿用舊的 base，沒有用。
- **staging-blackbox**：repo 沒有設定 `vars.VIBESEC_TARGET_URL`，所以 staging-blackbox 只會打 job 內啟動的 vulnapp。
- **合併條件**：`main` 沒有 required status checks。要確認某個 check 是不是合併條件，用 `gh api repos/chinchiang/MultiAgentDelta/rulesets` 查（#209）。
- **shadow → enforce**：切換條件、切換程序與退回程序（含 `break-glass`）見 `docs/08-harness-agent.md` §5.1（#333）。agent 可以準備切換 PR 或退回 PR，但不得合併（AGENTS.md 規則 1）。

---

<a id="english"></a>

# Agent workflow: implementing a ticket, opening a PR, merging

Follow this file whenever you implement a ticket (`/mattpocock-skills:implement`). `AGENTS.md` holds the rules; this file covers only the process, the pass criteria, and the gotchas.

## Steps for every ticket

- For image updates, verify the manifest SHA-256 against the official registry and pin the digest in workflows. Match Checkov to `requirements-evals.in` and update ZAP in `scripts/run_evals.py` too. Rerun `tests/test_supply_workflows.py` and compare evaluations case by case.

0. **Prepare a main worktree**: `git fetch -q origin && git worktree add /tmp/wt-main origin/main`. Steps 3, 4, 5, and 7 all use this `origin/main`; remove it after the merge in step 9 (`git worktree remove /tmp/wt-main`).
1. **TDD**: write the test first and confirm it is **red**. Red means it reports FAIL rather than crashing. For test injection, see "Gotchas" below.
2. **Mutation testing**: make one mutation per new check, confirm the mutation was actually applied (non-empty diff), and confirm the selftest reports FAIL rather than crashing. Do mutations and mode switches inside `/tmp/wt-main`, another worktree, or a trusted-tree copy (`vibesec_policy.tree_copy`), and leave tracked files (such as `vibesec.yaml`) untouched.
3. **Worktree comparison**: run the same scenarios on `/tmp/wt-main` and on the branch, and compare outputs and exit codes item by item. Normalize timestamps, SHAs, temporary paths, and durations first. The step is done when the two sides match, or when every difference is listed in the PR as an intended change; both sides raising, or both producing nothing, does not count as a match.
4. **Case-by-case eval comparison**: on the same machine with the same flags, run `run_evals` once in `/tmp/wt-main` and once on the branch, then compare with `compare_evals.py`, which must exit 0 (see "Pass criteria"). When G5, G6, or a workflow changes, also compare the vulnapp run (drop `--no-target`).
5. **validate**: `python3 -I scripts/ci_validate.py --trusted /tmp/wt-main` must exit 0, meaning all three validate runs in CI report 0 errors: the PR version, the trusted-tree version checking the project tree (the PR head; catches version skew, #207, #235), and a copy with mode switched to enforce (#223). Runs 1 and 3 are in the repo-validate job; run 2 is in the separate repo-validate-trusted job (check name "受信任驗證（default branch 的 validate.py 驗 PR head）"), which runs none of the PR's code (#508). The copy holds only git-tracked files and new files not yet added (plus `.git`), matching the tree CI checks out. validate runs every `scripts/*.py` selftest automatically; no separate loop is needed. The second run sets `VIBESEC_VALIDATE_NO_TARGET_CODE=1` and uses `python3 -I`, so it does not run the project tree's selftests or `tests/` unittests (runs 1 and 3 do); every other check still runs, including the check that no selftest or test was deleted (#508; replaces the #441 approach). Exit code 2 means the result could not be determined and does not count as a pass (#238).
6. **Code review**: `/mattpocock-skills:code-review`. Standards and Spec sub-agents run in parallel; report the two axes separately, with one line for the worst issue in each. The step is done when every finding on both axes is fixed or the PR states why it was left as is. After fixing, rerun steps 2 and 5.
7. **Local gitleaks**: must find nothing.
   ```bash
   "$(python3 -I scripts/fetch_gitleaks.py)" git --config /tmp/wt-main/config/gitleaks.toml \
     --gitleaks-ignore-path /tmp/wt-main/.gitleaksignore --ignore-gitleaks-allow \
     --log-opts="--text --diff-merges=remerge origin/main..HEAD" --no-banner --redact .
   ```
   - The flags must match the G2 step in `pr-gates.yml` (`id: gitleaks`); `validate.py` checks this (#366); `--log-opts` must also include `--diff-merges=remerge`, or content that appears only in a merge commit (a key added while resolving a conflict) is not seen (#548). The config and ignore list come from `/tmp/wt-main` (main), matching PR CI: CI reads its config from `_trusted/config/gitleaks.toml`, and the trusted action replaces `.gitleaksignore` with the default branch's version; even if the PR changes `gitleaks.toml`, scan with main's version. Without `--config`, only the built-in rules applied: locally there were no leaks, while CI's G2 failed on a `config/gitleaks.toml` rule (PR #360).
   - If a finding is already in the branch history, a fix-up commit is not enough: PR CI scans the whole commit range. Squash into a commit without the finding first, then push with `--force-with-lease`.
   - `fetch_gitleaks.py` gets and caches gitleaks at the version and SHA-256 pinned in nightly; exit code 2 means no verified binary was obtained, and the step cannot be skipped (#241).
8. **Open the PR and wait for CI**: once CI finishes, compare it with the most recently merged PR using `compare_ci.py` (see "Pass criteria").
9. **Merge only when the maintainer says so**: `gh pr merge <n> --squash --delete-branch --match-head-commit <sha>`. `<sha>` must be the full 40-character SHA; GitHub rejects a short SHA (`Could not coerce value ... to GitObjectID`).

Other rules:
- Where the spec is silent and the change affects invariant fields (status, status_reason, findings_count, coverage, exit codes), ask the maintainer with a recommended answer, and record the decision as an issue comment.
- The PR lists every change that makes checks stricter (for relaxing, see AGENTS.md rule 1).
- Ask before outward-facing actions, such as triggering staging-blackbox or changing issue labels. After a PR is merged and its issue closes, if the issue still has `needs-triage`, ask whether to remove it.
- Commits, PRs, and issues are written in Traditional Chinese; the closing attribution follows the harness instructions.
- To work in the isolated container that cannot see host files (`c-claude`, #701), see [c-claude-container.md](c-claude-container.md).
- A new architecture review round: `improve-codebase-architecture` → `grilling` (each round asks every question that can be asked now, each with a recommended answer) → `to-spec` (a parent issue labelled `ready-for-agent`) → `to-tickets` (native GitHub sub-issues with blocking relationships) → `implement` for each ticket in order.

## Pass criteria

### Evals: case-by-case identical to main

```bash
(cd /tmp/wt-main && python3 scripts/run_evals.py --no-network --no-target --baseline evals/baseline.yaml --json /tmp/ev-main.json --md /dev/null)
python3 scripts/run_evals.py --no-network --no-target --baseline evals/baseline.yaml --json /tmp/ev-branch.json --md /dev/null
python3 scripts/compare_evals.py /tmp/ev-main.json /tmp/ev-branch.json   # 0 identical, 1 differences, 2 cannot compare, 4 usage error
```

- The criterion is `compare_evals.py` exiting 0, not the absolute numbers.
- PR CI also has an eval job, "評測（離線子集，與 main 逐案比對）" (#512): it runs the PR head with main's `run_evals.py`, cases, and baseline, then compares with `compare_evals.py --allow-new`, failing when an existing case changes outcome and only listing new cases. It runs `--no-network --no-target`, so cases that need the network or the target lab are not checked, and it does not replace this local step. When you change an interface that `run_evals.py` calls, land it on main first with a prefactor PR (see "Version skew").
- `compare_evals.py` compares every field exactly, with no normalization; `run_evals` is responsible for reproducible output. Integration scenarios start local services on random ports (the G5 stub and canary, the G1 proxy), and their addresses are replaced with fixed placeholders such as `<評測 stub>` before they are written into case rows, so two runs of the same code compare as identical (#476). If a value changes from run to run, fix `run_evals` instead of ignoring the value when comparing.
- `evals/baseline.yaml` is the contract for nightly's full environment. When local tools are missing, `run_evals --baseline` always reports regressions and exits 1; that is expected.
- Two runs where every case is untested also compare as identical, but that only means the environment ran none of those cases. The gates under comparison must have executed cases (`executed` greater than 0 in the summary).
- run_evals uses these tools: `VIBESEC_GITLEAKS` or `gitleaks` on PATH, `VIBESEC_CHECKOV` or `checkov` on PATH, and `semgrep`, `docker`, `uv`, and `git` on PATH. A missing tool turns its cases into untested.
- **gitleaks**: the version and SHA-256 must match `GITLEAKS_VERSION` and `GITLEAKS_SHA256` in `.github/workflows/nightly-full.yml`. Use `export VIBESEC_GITLEAKS="$(python3 -I scripts/fetch_gitleaks.py)"`: it reads the pinned values from nightly, verifies the hash before extracting the download, and caches the binary under `$XDG_CACHE_HOME/vibesec/` (default `~/.cache/vibesec/`), so later runs do not download again.

Reference values (2026-12-01, 154 cases; this machine has gitleaks 8.28.0 (`VIBESEC_GITLEAKS`), `uv`, and `docker`, but not semgrep, syft, grype, or checkov; without `VIBESEC_GITLEAKS`, 7 G2 cases become untested):

| Flags | TP | TN | STATUS_OK | untested |
| --- | --- | --- | --- | --- |
| `--no-network --no-target` | 31 | 27 | 9 | 87 |
| `--no-network` (with vulnapp) | 51 | 46 | 9 | 48 |

A second set of reference values (2026-12-18, 197 cases; this machine also has semgrep 1.179.0, otherwise as above): `--no-network --no-target` gives TP 70, TN 59, STATUS_OK 9, untested 59.

When the numbers disagree, compare the tool sets before suspecting the code.

### CI: identical to the most recently merged PR

```bash
base=$(gh pr list --state merged --limit 1 --json number --jq '.[0].number')
python3 -I scripts/compare_ci.py <PR> --baseline "$base"   # 0 expected differences only, 1 differences to explain, 2 cannot compare, 4 usage error
```

- `compare_ci.py` only reads the GitHub API. In one run it prints the checks (counts per state, differences, and checks not produced by a workflow with their source), the gate table, G1 (known vulnerabilities, KEV hits, whether slopcheck was skipped, and that day's nightly on main), the hypothetical decision (what enforce would decide under shadow, #334), and the errors and warnings of the three validate runs (in the repo-validate and repo-validate-trusted jobs; runs from before #508 have only the former, and the three runs are still read from it), then sorts the differences into "expected" and "to explain" (#240). The output can be pasted straight into the conversation or a PR comment.
- Requires `gh >= 2.97.0` (`gh api --allow-escape-sequences`, used to fetch job logs, was added in `gh 2.97.0`); when `gh` is older or its version cannot be read, `compare_ci.py` asks you to upgrade at startup and exits 2 (#274).
- Only five kinds of difference are expected: Dependabot's `.github/dependabot.yml` configuration check (GitHub creates it only when the PR touches that file); the presence or count of the "目標分支一致性" (base consistency) check from `pr-base-changed.yml` (it depends on how many events the PR had, #368; a failure is still reported); a G1 known-vulnerability count equal to that day's nightly; the G1 allowlist line appearing only on the side where slopcheck scanned; and the hypothetical decision appearing only on the PR (the baseline predates #334), or only on the baseline when the PR is already in enforce. Every other difference must be explained in the PR by the change that caused it.
- Exit code 2 means the comparison could not be made and does not count as a pass: the PR's checks or workflow runs have not finished (CI incomplete; the script does not compare and does not poll, so wait for CI in the background and run it afterwards), a run or job is missing, a log lacks a required line, or `gh` is too old or failed.
- In shadow mode a blocking finding still shows green, so always read the gate-table comparison rather than the check colours.

Reference values (2026-10-17): 15 pass / 5 skipping; since #368 the "目標分支一致性" (base consistency) check adds one, so 16 pass / 5 skipping. What decides each row:

| Gate | Status | blocking/advisory | Decided by |
| --- | --- | --- | --- |
| G1 | `pass` | 0/the count in that day's nightly | The advisory findings are grype known vulnerabilities (not in KEV), including #128 (a transitive dependency blocked upstream). The vulnerability database updates daily and the count moves with it, so compare against that day's (UTC) nightly on main (`compare_ci.py` fetches it), not against the last merged PR. G1's slopcheck scans only when the PR touches dependency manifests or rule files (including `*.md`), and then adds the line "忽略的 allowlist 條目：requests…已過期"; see #210 |
| G2 | `pass` | 0/0 | |
| G3 | `pass` | 0/0 | `incomplete` when the PR touches a file semgrep cannot parse (blocking 0; G3 is not in `incomplete_gate_is_blocking_in_enforce`, so it does not block in enforce either). The cause is a tool parse failure: semgrep 1.179 fails to parse some workflows and YAML files containing Chinese (#457, #461), and every execution notification at warning or above counts as incomplete (#456). To see which files do this, read the "工具通知清單" lines in the summary log, or the semgrep job log of the main nightly. `compare_ci` compares the PR's list with the main nightly's full-scan list, counting entries by kind, rule, and file: if every entry is in the nightly list, it counts as expected; if the G3 row differs only because of these tool parse failures, that row counts as expected too; each extra entry is listed as needing explanation; if the PR's or the nightly's list cannot be read, it exits 2 |
| G4 | `incomplete` | 0/0 | CI does not run the LLM review; it does not block in enforce either, see #215 |

## Gotchas

- After approval or dismissal, the G4 rerun only updates the comment. Rerun the entire PR gates workflow for that PR to refresh the required VibeSec Summary check.

- **Version skew**: PR CI runs the PR head's workflows and actions but calls the scripts in `_trusted/` (main). A new module or function that an action or workflow needs must land in main first through a prefactor PR (#207). Version skew at the validate level (the trusted tree's checks do not recognize the PR's new files) is caught locally by `ci_validate.py` in step 5 (#235, #238).
- **CodeQL naming**: CodeQL treats return values of functions whose names contain `trusted`, `secret`, or `key` as sensitive data (#208). When this happens, rename the function.
- **gitleaks false positives on runs of identifiers**: runs of quoted identifiers or file names in code are flagged as secrets by gitleaks' `generic-api-key` rule, turning G2 into `fail`. Real cases were a tool-alias table (`"api-…": "a long identifier string"`) and the old selftest file-name list in `validate.py`. Two ways to write them: follow `TOOL_ALIASES` in `scripts/gate_verdict.py` and keep the prefix in a variable that you concatenate, or derive the list in code instead of hard-coding it, as `validate.py` now detects scripts that have a selftest. Once such a false positive reaches main it stays in git history for good, so nightly's full-history scan fails every night until the owner adds a fingerprint to `.gitleaksignore` (#139; it happened on 2026-10-12 and again on 10-13, see the notes in `.gitleaksignore`). Before pushing, see step 7.
- **Stuck Checkov**: the Checkov check run sometimes stays `in_progress` even though the SARIF has been received. Close and reopen the PR (or push a new commit) to rerun the whole workflow; do not rerun only the G3 IaC job (see the next item).
- **Rerunning CI**: to rerun, close and reopen the PR, or push a new commit, so the whole workflow runs again. **Do not** rerun a single job (`gh run rerun --job`, or "Re-run this job" in the UI): the new attempt uploads another artifact with the same name while the previous attempt's copy stays, so a downloader can read the old result (artifact IDs do not necessarily increase over time). Jobs that download artifacts therefore first check the copy count with `scripts/artifact_guard.py plan`; when a name has more than one copy, none is used and the gates that depend on it are `incomplete` (#478).
- **mode**: the rules are in ADR 0002. A workflow step that reads mode is caught by `ci_invariants.step_mode_decisions` (#209); an action that outputs mode is caught by `ci_invariants.action_mode_reader_problems` (#220).
- **pending in the verdict**: the verdict treats only `untested` as unfinished; `pending` means "awaiting merge" and counts as untested only at `finalize` (#213).
- **Test injection**: use `vibesec_policy`'s `temp_policy_root`, `broken_policy_root`, `modeless_policy_root`, `mode_policy_root(line)`, `tree_copy(line)`, `set_mode_line`, and `write_policy_key`, or `sarif_gate.main_with_policy`. Each of G1's four producers has a `check_run(args, **deps)` factory; call `.execute(policy_root=…)` on its result (#246): inject deps.dev for the maintenance check with `fetch=` or `transport=` and `gh` for provenance with `verify=`; point `VIBESEC_SYFT` at a fake syft script for SBOM; KEV reads only files and has no external dependency. Gate command-line parameters stay unchanged.
- **Review-packet fingerprint key**: `review_packet.py` computes mask fingerprints with HMAC-SHA256, taking the key from `VIBESEC_FINGERPRINT_KEY`, then `~/.config/vibesec/fingerprint-key` (created on first run with mode 0600 and kept out of the repo); if neither is available, the key is shorter than 32 bytes, or the key file is more permissive than 0600, it does not produce a packet (exit 2). To get the same fingerprints on different machines, set the same `VIBESEC_FINGERPRINT_KEY` everywhere. The same key also seals review packet provenance marks (`scripts/vibesec_provenance.py`, #329, ADR 0004): `prepare_comparison.py` needs it to seal eval review packets and `review_provider.py` needs it to verify marks, but both stop when no key is available and never create one (only `review_packet.py` does). Selftests always inject the key and `HOME` (through an `environ` argument, or `VIBESEC_FINGERPRINT_KEY` plus a temporary `HOME`) and never touch the real home directory (#230).
- **`python3 -I`**: g4_static and the action run with `-I`, so imports must come after `sys.path.insert`.
- **ID scan**: `validate.py` scans scripts for `vibesec.gN.*` and `VS-G*-*`, test data included, so use IDs that exist in the catalogs.
- **Invariants scan comments**: `step_mode_decisions` skips bash comment lines; other invariants may not. Reword comments to avoid the forbidden strings.
- **Bilingual docs**: only the bilingual set (see "文件語言" in AGENTS.md) needs both language sections updated together; a change to `AGENTS.md` also updates its English translation `docs/agents/rules.en.md`; all other documents are Traditional Chinese only. `validate.py` checks the anchors, language links, and heading structure inside the set, and that the translation has the same heading structure as `AGENTS.md` (`scripts/bilingual.py`); sentence-by-sentence correspondence is left to review.
- **Running validate in a worktree**: when the project tree is a git worktree (`.git` is a file), the enforce copy builds its own independent `.git` with `git clone --local --no-hardlinks`; its HEAD and index match the project tree, and git operations in the copy never touch the original worktree. Step 5 can therefore run directly inside a worktree (#339).
- **Selftest mode**: selftests pin the mode with `tree_copy("mode: …")` instead of relying on the repo's current `vibesec.yaml`. CI's repo-validate runs validate again in a copy whose mode is enforce, so a selftest that depends on the repo's mode fails at the PR stage (#223).
- **Changing a PR's base branch**: `pr-gates` does not listen for `edited`, so editing only a PR's title or body does not rerun it (#368). If you change the base branch, the "目標分支一致性" (base consistency) check from `pr-base-changed.yml` turns red: the pr-gates results were computed against the old base and are void. Close and reopen the PR, or push a new commit, to rerun; `gh run rerun` reuses the old base and does not help.
- **staging-blackbox**: the repo has no `vars.VIBESEC_TARGET_URL`, so staging-blackbox only hits the vulnapp started inside the job.
- **Merge requirements**: `main` has no required status checks. To check whether a given check gates merging, query `gh api repos/chinchiang/MultiAgentDelta/rulesets` (#209).
- **shadow → enforce**: the switch conditions, switch procedure, and rollback procedure (including `break-glass`) are in `docs/08-harness-agent.md` §5.1 (#333). An agent may prepare the switch PR or the rollback PR but must not merge it (AGENTS.md rule 1).
