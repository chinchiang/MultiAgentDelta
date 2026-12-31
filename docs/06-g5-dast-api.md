# 06 G5 DAST 與 API（黑箱；部署至 Staging 後、上線前）

| 項目 | 值 |
|---|---|
| 閘門 ID | `G5` |
| 性質 | 黑箱、由外而內；staging 階段；需要兩個不同權限帳號的 Token |
| 設定 | `vibesec.yaml` → `gates.g5_dast_api`（`tools: [zap-baseline, zap-api-scan, api-probes]`、`checks: [bola_idor, jwt_alg_none, jwt_alg_confusion, ssrf_metadata, swagger_exposed, graphql_introspection, debug_stacktrace, rate_limit, rate_limit_llm, session_check, cors_reflect_origin]`、`timeout_seconds: 1800`）；各受測服務的資源、受保護路徑與「不適用」在 `config/target-profiles.yaml`（受測服務宣告，見「自動化作法」） |
| 設定檔 | `config/zap/api-scan.conf`、`config/target-profiles.yaml` |
| 負責 | Red Team |
| 硬規則 | 探針只能對 `VIBESEC_TARGET_URL` 指向的、已授權的測試環境執行（AGENTS.md 規則 8）。CI 中由 repo 管理者設定的 Actions 變數 `vars.VIBESEC_TARGET_URL` 提供，工作流不接受手動輸入的目標；目標主機還必須在 `config/targets.yaml` 的允許清單（`scripts/target_guard.py`，預設只允許本機靶場），否則不送任何探針、G5／G6 `incomplete` |

## 對抗成因

兩類問題在原始碼靜態看不出來，必須對跑起來的服務實測：

1. **開發便利設定外溢**：AI 為了讓你「馬上能測」而開啟 Swagger UI、GraphQL Introspection、Debug Mode，並讓錯誤回應吐出 Stack Trace。這些在 staging 很方便，忘了在正式關閉就變成攻擊者的地圖。
2. **授權繞過只有打才知道**：owner binding 是否真的生效、JWT 是否真的拒絕 `alg:none`、URL 匯入是否真能讀中繼資料——靜態規則只能給「候選」，G5 用真實 HTTP 交換把它變成 E3 證據。這也是白箱 → 黑箱映射的落地點（見 docs/00 §4）。

## 觸發時機與性質

- 部署到 staging 後、上線前可由部署流程呼叫可重用工作流 `.github/workflows/staging-blackbox.yml`（`on.workflow_call`，搭配 GitHub Environment protection 或 required check 阻擋發布，#543）；每週日 `schedule` 則作為**例行複測**。`workflow_call` 不接受任意目標 URL 作為 input，目標固定由管理者設定的 `vars.VIBESEC_TARGET_URL` 指定並必經 `target_guard.py` 驗證（AGENTS.md 規則 8）。兩個帳號固定讀 `VIBESEC_TOKEN_A`、`VIBESEC_TOKEN_B`（或依 `target-profiles.yaml` `auth` 動態登入，#545；以前 `vibesec.yaml` 的 `stage`、`target_url_env`、`two_account_test`、`account_a_token_env`、`account_b_token_env` 沒有讀取者，#386 刪除）。
- 需要 `VIBESEC_TARGET_URL`、`VIBESEC_TOKEN_A`、`VIBESEC_TOKEN_B`。**缺任一 → G5 `incomplete`**（雙帳號測試是必要條件），不得記 pass（AGENTS.md 規則 2）；但已實測到 blocking 發現時記 `fail`（blocking 優先，比照 G6），未完成項目寫進 `status_reason`，避免缺一個帳號就讓 blocking 發現在 enforce 下放行。
- 性質：實證型發現（雙帳號 BOLA 成功、`alg:none` 被接受、SSRF 讀到中繼資料）為 blocking；這些是可重現的確定性證據，彙整成 finding 時記 `evidence_grade: E3`（欄位由報告彙整 `scripts/build_reports.py` 填寫，見 docs/10 §1；閘門的 SARIF 與 gate JSON 不帶這個欄位）。資訊外溢多為 advisory。

## 核心任務

### 1. 雙帳號 BOLA / IDOR 實測（`bola_idor`）

原則：必須持有至少兩個不同主體 / 權限的 Token，才能實證授權；以 B 的 Token 存取 A 的資源 ID。受測資源與受保護路徑定義在 `config/target-profiles.yaml`（帳號 A = 受害者、B = 攻擊者同角色、ANON = 無 Token）；缺任一帳號 token → G5 `incomplete`（見「觸發時機與性質」）。

ZAP（`zap-api-scan`／`zap-baseline`）在 `staging-blackbox.yml` 中持有 `VIBESEC_TOKEN_A` 時透過 `-z` replacer 規則動態注入 `Authorization: Bearer <token>`（以 `::add-mask::` 遮罩、不印進 log、不寫入 `reports/` artifact，符合 AGENTS.md 規則 7），並將 `--authenticated`／`--unauthenticated` 傳給 `scripts/g5_zap.py`。若受測服務在 `config/target-profiles.yaml` 宣告了需認證端點（`session_check`、`bola_idor` 或 `jwt_paths` 且非 `not_applicable`），但 ZAP 未帶認證 token，則零警示不得記 `pass`，一律記 `untested`（`受測服務宣告有需認證端點，但 ZAP 未帶認證 token`；#354）。雙帳號 BOLA 仍由 `scripts/g5_api_probes.py` 執行。

```bash
export VIBESEC_TARGET_URL=https://staging.example.com
A="Authorization: Bearer $VIBESEC_TOKEN_A"
B="Authorization: Bearer $VIBESEC_TOKEN_B"

# 1) A 建立資源，取得 id
TID=$(curl -s -X POST "$VIBESEC_TARGET_URL/api/todos" -H "$A" -H 'Content-Type: application/json' \
      -d '{"title":"vibesec-bola-probe"}' | jq -r .id)

# 2) B 讀 A 的資源 → 期望 403/404；得到 2xx = BOLA
curl -s -o /dev/null -w '%{http_code}\n' "$VIBESEC_TARGET_URL/api/todos/$TID" -H "$B"        # 期望 403 或 404
curl -s -o /dev/null -w '%{http_code}\n' -X PUT "$VIBESEC_TARGET_URL/api/todos/$TID" -H "$B" \
     -H 'Content-Type: application/json' -d '{"title":"hijacked"}'                            # 期望 403/404
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE "$VIBESEC_TARGET_URL/api/todos/$TID" -H "$B"

# 3) ANON（無 Token）讀 → 期望 401/403；得到 2xx = 前端防禦假象（缺 Session 驗證）
curl -s -o /dev/null -w '%{http_code}\n' "$VIBESEC_TARGET_URL/api/todos/$TID"

# 4) 列表隔離：B 的清單不得出現 A 的 marker
curl -s "$VIBESEC_TARGET_URL/api/todos" -H "$B" | grep -q 'vibesec-bola-probe' && echo "FAIL: list leaks A's data"
```

- B 取得 2xx → `vibesec.g5.bola-cross-account`（blocking，CWE-639，E3）。
- ANON 取得 2xx → `vibesec.g5.missing-session-check`（blocking，CWE-287，E3）。
- 自動化（`bola_idor`）：api-probes 只驗受測服務宣告的 `bola_idor.resources`（每筆寫明 `path`、擁有者 `owner: account_a`、選填的 `owner_marker`），每筆都以 A、B 的 token 各讀一次，不再從固定路徑猜資源。
  - `fail`：B 對任一筆拿到 200，且內容含 `owner_marker`（沒宣告 marker 時，B 拿到 200 就算）。
  - `pass`：**每一筆**都同時滿足：A 拿到 200（有 marker 時內容也要含 marker），B 拿到 401/403/404。原因寫明驗過幾筆。
  - `untested`：其他情況，例如 A 不是 200、A 的內容不含 marker、宣告了 marker 但 B 拿到 200 卻不含 marker、B 回 5xx；缺任一個 token；沒有宣告。
- 自動化（`session_check`）：api-probes 對受測服務宣告的 `session_check.protected_paths` 逐一送「無 token」與「無效 token」請求；任一取得 2xx → fail；兩者皆 401/403 → pass；其餘（404、5xx、連線失敗）→ untested；沒有宣告 → untested（探針無法從外部推斷哪些端點該受保護，incomplete ≠ pass）。這份清單以前在 `vibesec.yaml` 的 `gates.g5_dast_api.protected_paths`，#319 搬進宣告；`vibesec.yaml` 再出現 `protected_paths` 時 `validate.py` 報錯。
- 完整 HTTP 交換（遮罩 Token）存證為規格要求，**尚未實作**：目前 staging 的 api-probes 只產出 `reports/g5-api-probes.sarif` 與 `reports/g5-gate.json`，不含原始 HTTP 交換檔。
- 功能層級（BFLA / 垂直越權）：一般使用者 Token 呼叫 `/api/admin/*` 必須 401/403。
- 工具：curl / httpx（harness `api-probes`）、Burp Suite Pro 的 **Autorize**（自動重放改用低權 Token）與 **AuthMatrix**（角色 × 資源矩陣）、Schemathesis 自訂 hook 對 OpenAPI 每個路徑跑雙帳號。

### 2. JWT：拒絕 alg:none、防 RS256 / HS256 混淆（`jwt_alg_none`、`jwt_alg_confusion`）

```bash
# alg:none — 去掉簽章並把 header alg 改 none；伺服器接受 = 可偽造任意身分
python3 - <<'EOF'
import base64, json
def b64(d): return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
hdr = b64({"alg":"none","typ":"JWT"})
pl  = b64({"sub":"1","role":"admin"})      # 宣稱 admin
print(f"{hdr}.{pl}.")                       # 空簽章
EOF
curl -s -o /dev/null -w '%{http_code}\n' "$VIBESEC_TARGET_URL/api/admin/users" \
     -H "Authorization: Bearer <上面輸出>"   # 得到 2xx = vibesec.g5.jwt-alg-none

# RS256 / HS256 混淆 — 拿伺服器「公鑰」當 HMAC 密鑰簽 HS256
# 取得公鑰（/.well-known/jwks.json 或 /publickey）→ 轉 PEM → 用它 HMAC-SHA256 簽 {"alg":"HS256"}
# 伺服器若用公鑰驗 HS256 簽章 → 接受 → vibesec.g5.jwt-alg-confusion
```

判定：`alg:none` 被接受 → `vibesec.g5.jwt-alg-none`；公鑰簽的 HS256 被接受 → `vibesec.g5.jwt-alg-confusion`（皆 blocking，CWE-347，E3）。白箱對應 `vibesec.g3.jwt-alg-*`。

CI 的 api-probes 只對受測服務宣告的 `jwt_paths`（兩項 JWT 檢查共用）送偽造 token，**每一條路徑分別判定**（#552）：帳號 A 的合法 token 在該路徑拿到 200、偽造 token 回 401／403 → 這條路徑拒絕；偽造 token 回 200 → 接受；合法 token 拿不到 200，或偽造 token 回 500、302、請求失敗 → 這條路徑無法驗證。任一條接受 → `fail`；否則任一條無法驗證 → `untested`（原因列出這些路徑）；每一條都拒絕 → `pass`。所以 `jwt_paths` 只列真的受 JWT 保護的路徑。`alg:none` 依序試 `none`、`None`、`NONE` 三種寫法（有些函式庫只擋小寫）：任一種被接受 → 接受，三種都 401／403 才算這條路徑拒絕。判定前依序檢查：宣告為不適用 → `not_applicable`（宣告的理由）；缺帳號 A 的 token → `untested`；token 不是三段格式 → `not_applicable`（「提供的 token 不是 JWT」）；沒有宣告 `jwt_paths` → `untested`（未宣告）。

`jwt_alg_confusion` 的四種狀態（incomplete ≠ pass）：探針讀登入 token 的 header `alg` →
- 對稱演算法（`HS*`）：無公鑰可混淆 → `not_applicable`（附理由）。
- 非對稱（`RS*`/`PS*`/`ES*`）：依序嘗試 `/.well-known/openid-configuration` 的 `jwks_uri`、`/.well-known/jwks.json`、`/jwks.json`；`jwks_uri` 只在通過授權目標的同源檢查時才排第一，不通過則記下原因、不抓取。在第一個含有 RSA 公鑰的來源取鑰：`kid` 相符的優先，沒有相符的就用該來源的第一把 RSA 公鑰（`scripts/g5_api_probes.py` 的 `_ProbeSession.fetch_pem`）。取得後以 stdlib 組出 SubjectPublicKeyInfo DER → PEM（須與伺服器公鑰逐位元組一致），再以 PEM 當 HMAC 金鑰、`alg=HS256` 重簽同一 payload 送至受保護端點：接受（200）→ `fail`（blocking）；明確 401/403 → `pass`；其餘 → `untested`。
- 取不到公鑰 → `untested`，附 advisory note，建議人工／Burp 驗證。

靶場 `examples/vulnapp` 預設以 RS256 簽發並於 `/.well-known/jwks.json` 公開公鑰；漏洞版驗章端接受 `HS256` 並拿公鑰 PEM 當 HMAC 金鑰（命中 `fail`），`VIBESEC_VULNAPP_MODE=patched` 則固定 `algorithms=[RS256]`（`pass`）。

### 3. SSRF 讀雲端中繼資料（`ssrf_metadata`）

針對「網址匯入 / 預覽 / webhook 設定 / 頭像 URL」等讓伺服器代為發出請求的端點：

```bash
for u in \
  "http://169.254.169.254/latest/meta-data/iam/security-credentials/" \
  "http://169.254.169.254/latest/api/token" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" \
  "http://[fd00:ec2::254]/latest/meta-data/"; do
  curl -s -X POST "$VIBESEC_TARGET_URL/api/import" -H "$A" -H 'Content-Type: application/json' \
       -d "{\"url\":\"$u\"}" | tee -a reports/g5/ssrf.log
done
# 回應含角色名 / AccessKeyId / token = vibesec.g5.ssrf-metadata（advisory，CWE-918，E3；同一端點若能抓到內部位址 canary，另記 blocking 的 vibesec.g5.ssrf-internal-fetch）
```

CI 的 api-probes 只測受測服務宣告的候選端點（`ssrf_metadata.candidates`：`path`、`method`（GET 放 query、POST 放 JSON body）、帶 URL 的參數名稱），每一筆送 metadata URL、內部位址 canary 與無關參數各一次。canary 預設是 `http://127.0.0.1:<目標的外部 port>/openapi.json`、標記字串 `openapi`；目標在反向代理後（外部 443、應用 8000）或該位址沒有 openapi 時打不中，可在宣告的 `ssrf_metadata.canary` 指定 `url` 與 `marker`（回應含 marker 才算抓到）。判定：任一筆讀到 metadata 或抓到 canary → `fail`；**每一筆**都以 400／403 拒絕 metadata URL **與 canary**、且改帶無關參數名時**不是**同一個狀態碼（代表是針對 URL 參數的拒絕，而不是缺參數驗證、整個端點需登入或 WAF 一律擋）→ `pass`，原因寫出驗過幾筆；其餘 `untested` 並列出沒驗過的候選端點。只看 metadata 的話，只用 denylist 擋 169.254、其他內網位址照抓的端點會記 `pass`（#552），所以 metadata 被拒、canary 卻沒有被明確拒絕也沒確認抓到時記 `untested`，原因提示可宣告 canary。

此處與 G3 `vibesec.g3.imdsv1-allowed` 直接呼應：IaC 未強制 IMDSv2 的白箱發現，由此黑箱證實是否真能取到憑證。

### 4. 開發設定外溢（`swagger_exposed`、`graphql_introspection`、`debug_stacktrace`）

```bash
# Swagger / OpenAPI 文件匿名可及
for p in /docs /redoc /swagger /swagger-ui.html /openapi.json /api-docs /v3/api-docs; do
  echo -n "$p "; curl -s -o /dev/null -w '%{http_code}\n' "$VIBESEC_TARGET_URL$p"   # 200 = vibesec.g5.swagger-exposed
done
# GraphQL Introspection
curl -s -X POST "$VIBESEC_TARGET_URL/graphql" -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{types{name}}}"}' | jq -e '.data.__schema' >/dev/null && echo "introspection ON"  # vibesec.g5.graphql-introspection
# Debug / Stack Trace：送畸形輸入誘發 500
curl -s "$VIBESEC_TARGET_URL/api/todos/not-an-int" -H "$A" | grep -Eqi 'Traceback|at .*\(.*:[0-9]+\)|DEBUG = True|Werkzeug' && echo "stack trace leaked"  # vibesec.g5.debug-stacktrace
```

CI 的 api-probes 只打受測服務宣告的路徑：

- `swagger_exposed`：逐條 GET `doc_paths`。任一條回 200 → `fail`；有一條請求失敗或回 5xx（伺服器錯誤不代表文件沒有暴露，#552）→ `untested`；每一條都有非 5xx 的回應、沒有 200 → `pass`。
- **SPA catch-all 基準偵測（#353）**：連線檢查後對已宣告的目標先送一次 `GET /__vibesec_nonexistent_<隨機hex>__`。當基準回應為 `HTTP 200` 且 `Content-Type` 屬 HTML（`text/html`／`application/xhtml+xml`）時，記錄移除請求路徑後的正規化 body SHA-256 作為基準指紋。後續 `swagger_exposed`、`jwt_alg_none`、`jwt_alg_confusion`、`session_check`、`rate_limit` 收到同為 `HTTP 200`、HTML `Content-Type` 且正規化 body SHA-256 與基準相符的回應時，不判 `fail` 也不判 `pass`，一律記 `untested`（原因：「目標回傳 SPA catch-all HTML（與不存在路徑基準相同），無法判定」）；真正的 JSON API 回應不受影響。
- `debug_stacktrace`：對宣告的每條 `api_paths`（與 CORS 共用）POST 型別混淆的 JSON（`{"query": 0, "message": 0, "input": 0, "id": 0}`）。任一回應含 stack trace 標記（不論狀態碼）→ `vibesec.g5.debug-stacktrace`；有一條請求失敗（逾時、斷線）→ `untested`。只有 2xx、輸入驗證錯誤（400、422）與 500 採計為「沒有外洩」的證據：500 代表輸入進了應用程式、處理時出錯，正是 stack trace 會外洩的情況，乾淨的 500 是直接的證據；404、405、401／403、501–599（可能來自代理或過載，輸入未必到達 handler）等沒有 stack trace 的回應不採計（#492）。沒有一條採計 → `untested`，原因列出路徑與狀態碼；有採計的 → 依採計的條數記 `pass`，原因寫出被排除的條數與路徑。不再請求不存在的路徑，也不讀 `openapi.json` 找 POST 端點（#319）。
- `graphql_introspection`：只 POST 宣告的 GraphQL 路徑。

GraphQL：回應含 `__schema` → `fail`；回 404／405 → `untested`（宣告了路徑卻沒有 GraphQL 端點；#319 之前推斷為 `not_applicable`，沒有 GraphQL 的服務請宣告不適用）；回 200／400 且是 GraphQL 格式（JSON 有 `errors` 或 `data`）但沒有 `__schema` → `pass`；401／403（需登入才看得到 schema）、3xx、5xx、非 GraphQL 格式的 200（例如 SPA 首頁）→ `untested`。

三者皆 advisory（CWE-200 / CWE-209）；但 Stack Trace 若洩漏原始碼路徑，harness 把該路徑回填為 SARIF 位置（黑箱 → 白箱）。

### 5. 速率限制與 Captcha（`rate_limit`）

```bash
# 登入 / 重設密碼：連續 50 次是否出現 429 或 Captcha 要求
code=$(for i in $(seq 1 50); do
  curl -s -o /dev/null -w '%{http_code}\n' -X POST "$VIBESEC_TARGET_URL/api/login" \
    -H 'Content-Type: application/json' -d '{"email":"a@example.com","password":"wrong"}'
done | sort | uniq -c)
echo "$code" | grep -q 429 || echo "FAIL: no rate limit on login"   # vibesec.g5.missing-rate-limit
```

CI 的 api-probes 只測受測服務宣告的登入端點（`rate_limit`：`path`、`method`、格式 `json`／`form`、帳號與密碼的欄位名稱），連續送 25 次失敗的登入：帳號固定是 `vibesec-probe`，密碼每次隨機，宣告裡不放任何真實帳密。25 次內出現 429 → `pass`；沒有 429 時，有任一次請求失敗、5xx 或 404／405（含全部失敗、全部 500、失敗與 404 混雜）→ `untested`（沒看到 429 不代表沒有限制，#552）；其餘 → `fail`。

缺速率限制 / Captcha → `vibesec.g5.missing-rate-limit`（advisory，CWE-770）。與 G6 的 Denial of Wallet 同源但不同層：G5 看 HTTP 層節流（含登入端點 `rate_limit` 與 LLM 端點 `rate_limit_llm`），G6 只測單次請求的放大。

#### LLM 端點速率限制（`rate_limit_llm`，#447）

排在 G5 探針最後執行（`rate_limit` 之後），沿用規則 `vibesec.g5.missing-rate-limit`（advisory），與登入端點的 `rate_limit` 分開記錄覆蓋狀態與 `not_applicable`：

- **宣告**：在 `config/target-profiles.yaml` 的 `llm` 下新增選填的 `rate_limit: {max_requests, window_seconds}`（皆為正整數）；端點、方法與 body 欄位沿用 `llm.chat`。缺少 `llm.chat` 或 `llm.rate_limit` → `untested`（原因「未宣告」），不提供預設值、不送任何請求；`checks.rate_limit_llm` 可宣告 `{not_applicable: "<理由>"}`。
- **探針與上限**：在 `window_seconds` 內依序（不並發）送出 `max_requests + 1` 次短 prompt 請求（不帶工具、不帶 context、不帶認證）；宣告有 `session_field` 時每次執行產生專屬隨機 session（`vibesec-rate-limit-<隨機值>`）。硬上限為每次最多 **30 次**（受信任程式常數，宣告不得調整）；`max_requests + 1 > 30` → `untested`，零請求。只打通過 `target_guard` 授權的目標（AGENTS.md 規則 8）。
- **判定與冷卻**：
  - 出現第一個 **429** 即停止 → `pass`，接著冷卻後再結束（取 `Retry-After` 或 `window_seconds`，上限 **120 秒**，冷卻時間寫進證據），避免後續 G5 ZAP 或 G6 收到 429。
  - 全部送完、全部 2xx 且耗時 ≤ `window_seconds` → `fail`，產生 `vibesec.g5.missing-rate-limit`（訊息標明 LLM 端點、方法、路徑、送出次數與宣告配額）。
  - 全部失敗、出現 401／403（端點需認證）、出現 5xx／逾時／非 2xx、或耗時超過 `window_seconds` 仍未見 429 → `untested`（原因列各狀態碼次數）。
  - 只有 `Retry-After` 沒有 429 不算 `pass`；回應 body 中自報的配額或用量欄位一律忽略（比照 #357）。
- **Out of scope**：LLM 端點認證（帶帳號 token）、並發／分散式壓測、調整 `missing-rate-limit` tier、把登入端點 `rate_limit` 改為宣告門檻。

### 5a. CORS 反射 Origin（`cors_reflect_origin`）

```bash
curl -s -o /dev/null -D - "$VIBESEC_TARGET_URL/openapi.json" -H 'Origin: https://vibesec-cors-probe.invalid' \
  | grep -i '^access-control-allow-'
# ACAO 等於送出的 Origin 且 ACAC: true → vibesec.g5.cors-reflect-origin
```

CI 的 api-probes 帶 RFC 2606 保留網域 `.invalid` 的 Origin（不可能在任何白名單內），逐條 GET 受測服務宣告的 `api_paths`（與 `debug_stacktrace` 共用；CORS 常只套在 API 路由，只測文件端點會漏）。任一端點的 ACAO 反射該 Origin 且 `Access-Control-Allow-Credentials: true` → `fail`（blocking，CWE-942）；有一條請求失敗 → `untested`。只有 2xx 回應採計為「沒有反射」的證據：404、405、401／403、5xx 代表請求沒有到達 handler，CORS 標頭不是它的真實回應，不採計（#492；以前 404 也算回應，`api_paths` 打錯時會記 `pass`）。沒有一條回 2xx → `untested`，原因列出路徑與狀態碼；有回 2xx 的、都沒有反射 → `pass`，原因寫出被排除的條數與路徑。反射不受採計限制：404 頁面上反射 Origin 並帶 credentials 仍是 `fail`。只反射、不帶 credentials 時，api-probes 不報此規則；但 ZAP 40040 的命中經 cwe-map 的 `implemented_by` 也對到 `vibesec.g5.cors-reflect-origin`（blocking），判定比 api-probes 寬（不要求 `Allow-Credentials`；ZAP 40040 的實際命中條件屬上游行為，未查證）。兩個來源會出現在同一條規則底下，ZAP 那筆的訊息開頭是 `ZAP 40040`。

### 6. ZAP 掃描

```bash
# API scan（以 OpenAPI 為範圍；主動注入掃描）。-O 必帶：沒有 -O 時 ZAP 匯入 OpenAPI 會改打 spec 的 servers（#505）
docker run --rm -v "$PWD:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t "$VIBESEC_TARGET_URL/openapi.json" -f openapi -O "$VIBESEC_TARGET_URL" \
  -c config/zap/api-scan.conf -r reports/zap-api.html -J reports/zap-api.json

# Baseline（被動 + spider；快速設定外溢與標頭）
docker run --rm -v "$PWD:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$VIBESEC_TARGET_URL" \
  -c config/zap/api-scan.conf -r reports/zap-baseline.html -J reports/zap-baseline.json
```

**只打授權目標（AGENTS.md 規則 8，#505）**：`target_guard` 只檢查目標 URL；ZAP 匯入 OpenAPI 時，沒給 `-O` 會改用 spec 的 `servers`，staging 的 spec 常把正式環境列在那裡。`-O <授權 URL>` 讓匯入與主動掃描都只送往授權目標（可含路徑前綴，例如 `https://staging.example.com/app`）。實測（ZAP 2.17.0，官方發行檔與同版 `zap-api-scan.py`；spec 的 `servers` 指向另一個本機 port）：

| 參數 | 授權目標收到的請求 | `servers` 主機收到的請求 | 報告的 site |
|---|---|---|---|
| 沒有 `-O`（修正前的 staging） | 137 | 2（匯入時的 `GET /items?q=q`、`GET /orders/10`） | 兩者都有 |
| `-O http://127.0.0.1:18001` | 417（API 端點也被主動掃描） | 0 | 只有授權目標 |
| `-O http://127.0.0.1:18001/app`（路徑前綴） | 472（`/app/items`、`/app/orders/…`） | 0 | — |

`scripts/g5_zap.py` 只採計與授權目標同 origin 的 site，是事後的第二道防線；請求本身由 `-O` 限制。CI 不變式 `ci_invariants.blackbox_egress_wiring` 檢查 staging 的 API Scan 帶 `-O`。

staging 直接以 `docker run` 執行 ZAP 官方映像（`ghcr.io/zaproxy/zaproxy:stable`，與原本 `zaproxy/action-*` 的預設映像相同），不用 `zaproxy/action-api-scan`／`action-baseline`：那兩個 action 一律把完整報告（含 request／response 證據）另外上傳成 artifact，`artifact_name` 留空也會改回 `zap_scan`，無法關閉（#510，見下方「自動化作法」）。容器只掛載 runner 暫存的空目錄（放一份規則檔），讀不到工作區。

`config/zap/api-scan.conf` 把 SQL / command / SSTI / XSS / CORS / Cloud Metadata 設 FAIL，資訊外溢與標頭設 WARN，timestamp / user-agent fuzzer 設 IGNORE；api-scan 與 baseline 共用這一份。**ZAP 不涵蓋 Prompt Injection**（交 G6）。

ZAP 的 JSON 報告由 `scripts/g5_zap.py` 轉成 G5 的覆蓋（`zap_api_scan`、`zap_baseline`）與 SARIF 結果，再併入 `reports/g5-gate.json`：
- conf 為 IGNORE／OUTOFSCOPE 的警示略過；conf 沒列且 riskcode 0（Informational）略過。
- rule_id 以 `config/catalogs/cwe-map.yaml` 的 `implemented_by` 反查（`zap:10038` → `vibesec.g3.missing-csp`、`zap:40040` → `vibesec.g5.cors-reflect-origin`，與 api-probes 的寬嚴差異見上方 CORS 段），查不到記 `zap:<pluginid>`（AGENTS.md 規則 3）；tier 一律查 `blocking-policy`，外部規則預設 advisory。其他 ZAP 規則要不要對到 vibesec 規則屬政策決定，由人類在獨立 PR 決定。
- 報告缺席或無法解析 → 該掃描 `untested` → G5 `incomplete`（incomplete ≠ pass）。
- 報告沒有任何 site（`site: []` 或缺 `site`：spider 沒掃到目標、目標不可達或 API 定義匯入失敗）→ 該掃描 `untested`；有 site 但零警示 → `pass`。
- 只採計 origin 與授權目標（`--target`，即已通過 `target_guard` 的 `VIBESEC_TARGET_URL`）相同的 site：scheme、host 不分大小寫，port 依 scheme 補預設值（`https://x` 與 `https://x:443` 相同）。報告只有別的 origin（重新導向、舊報告、設定錯誤）→ 該掃描 `untested`，理由列出實際的 site；別的 origin 上的警示不列為發現。沒給 `--target` → 兩個掃描都 `untested`。

### 7. 其他工具

- **Nuclei**：YAML 範本快掃已知 CVE 與錯誤設定（`nuclei -u "$VIBESEC_TARGET_URL" -tags cve,exposure,misconfig -se sarif -o reports/nuclei.sarif`）。
- **Schemathesis**：以 OpenAPI 做屬性測試 / fuzzing，自動覆蓋每個路徑，可掛雙帳號 hook（`schemathesis run "$VIBESEC_TARGET_URL/openapi.json" --checks all --report`）。
- **Burp Suite Pro**：Autorize / AuthMatrix 的互動式授權測試（L2 / L3）。

## 自動化作法

`.github/workflows/staging-blackbox.yml` 的 G5 job：

1. 以 `.github/actions/vibesec-trusted` 取出 default branch 的判定程式、政策與 `mode`（`_trusted/`）。
2. 決定目標（`vars.VIBESEC_TARGET_URL`，未設定則啟動本機靶場），以 `scripts/target_guard.py` 比對 `config/targets.yaml`；被拒 → 之後打目標的步驟全部略過，G5／G6 `incomplete`。
3. 取得雙帳號 token（缺 → `incomplete`；已有 blocking 發現則 `fail`）。
4. 依序：ZAP api-scan（帶 `-O <授權 URL>`）→ ZAP baseline（以 `docker run` 執行，各自把 `report_json.json` 搬到 `reports/zap-*.json`）→ `scripts/g5_zap.py` → `api-probes`（雙帳號 BOLA、JWT、SSRF、設定外溢、rate limit；腳本內再查一次授權，並合併 `reports/g5-zap.json`）。`api-probes` 的 mode 取自受信任政策（`VIBESEC_CONFIG` 所在的受信任樹的 `vibesec.yaml`，ADR 0002）：mode 缺席或不是 `shadow`／`enforce` → 政策讀不到，照樣寫出 `incomplete` 的 `reports/g5-gate.json`（mode 記 `enforce`、未送出任何探針）。`api-probes` 不讀環境變數 `VIBESEC_MODE`（#203 移除；以前必填，#186）。
5. 產出 `reports/g5-gate.json` 與 `reports/g5-api-probes.sarif`。
6. 「黑箱彙整與判定」：shadow 或目標是靶場 → 只報告；enforce 且外部目標 → G5／G6 有 blocking 發現（或政策列為 enforce 下 incomplete 也擋的閘門 incomplete）就讓 job 失敗。
7. 判定之後上傳 artifact（`vibesec-blackbox-reports`）。**外部目標只上傳閘門結果**（AGENTS.md 規則 7，#510）：`reports/g5-gate.json`、`reports/g6-gate.json`、`reports/g5-api-probes.sarif`、`reports/g6.sarif`、`reports/blackbox-status.md`；ZAP／promptfoo／garak 的原始輸出、log 與出口代理紀錄都不上傳（公開 repo 的 artifact 任何登入的 GitHub 使用者都下載得到，外部目標的回應是未分類資料）。打 job 內啟動的靶場時維持完整上傳 `reports/`。目標步驟沒有寫出 `is_vulnapp` 時當成外部目標。閘門 JSON 與自產 SARIF 的證據摘錄有長度上限（`gate_result.cap_excerpts`：`coverage[].reason`、SARIF `message.text` 各 1000 字，`status_reason` 4000 字，超過的部分換成「…（已截短，原長 N 字）」）。CI 不變式 `ci_invariants.blackbox_artifact_scope` 檢查外部目標的上傳路徑只有這五個檔案。
8. harness 把每筆黑箱發現嘗試回填白箱位置（docs/00 §4）。

### 受測服務宣告（target profile）

api-probes 依「受測服務宣告」決定要驗哪些資源、哪些檢查適用（#319、ADR 0005；詞彙見 GLOSSARY.md）。宣告檔是受信任樹的 `config/target-profiles.yaml`，格式見 `schemas/target-profile.schema.json`，由 `validate.py` 檢查。

- **鍵是正規化後的 origin**：`scheme://host:port`（scheme 與 host 小寫、port 一律寫出）。目標 URL 的 origin 必須完全相同才算對上，不用萬用字元，也不做後綴比對；只差 port 或 scheme 就對不到。
- **不影響允許清單**：宣告只描述「怎麼測」。目標要先通過 `config/targets.yaml` 與 `scripts/target_guard.py`，宣告不能讓目標變成允許。
- **不由受測方提供**：宣告放在受信任樹（`/config/` 受 CODEOWNERS 保護），探針不讀目標上的任何宣告（例如 `/.well-known/`）。
- **沒有宣告，或宣告裡沒列某一項**：依賴宣告的檢查記 `untested`，原因寫「未宣告」，不退回內建的猜測路徑。
- **宣告檔讀不到、無法解析或不符 schema**：所有檢查記 `untested`，G5 `incomplete`，api-probes 不送出任何請求。壞的是別的目標那一筆也一樣。
- **不適用**：每個檢查都可以寫成 `{not_applicable: "<理由>"}`，記 `not_applicable`，原因是宣告裡的理由；沒附理由就是 schema 錯誤。
- **外部的受測服務必須先新增宣告**：在獨立 PR 新增該目標的一筆（同時把網域加進 `config/targets.yaml`）。沒有宣告時大多數檢查是 `untested`、G5 是 `incomplete`，blackbox 的失敗通知會回報。

全部 11 項檢查都讀宣告。各檢查的宣告：

| 檢查 | 宣告 |
|---|---|
| `bola_idor` | `checks.bola_idor.resources`：`path`、`owner: account_a`、選填的 `owner_marker` |
| `session_check` | `checks.session_check.protected_paths` |
| `ssrf_metadata` | `checks.ssrf_metadata.candidates`：`path`、`method`、`param`；選填 `checks.ssrf_metadata.canary`：`url`、`marker`（內部位址 canary，預設打目標自己的 `/openapi.json`） |
| `rate_limit` | `checks.rate_limit`：`path`、`method`、`format`、`username_field`、`password_field` |
| `rate_limit_llm` | `llm.chat` ＋ `llm.rate_limit`：`max_requests`、`window_seconds`（`checks` 底下只能宣告不適用） |
| `graphql_introspection` | `checks.graphql_introspection.path` |
| `swagger_exposed` | `checks.swagger_exposed.doc_paths` |
| `cors_reflect_origin`、`debug_stacktrace` | 目標層級的 `api_paths`（`checks` 底下只能宣告不適用） |
| `jwt_alg_none`、`jwt_alg_confusion` | 目標層級的 `jwt_paths`（同上） |

連線檢查是 `GET /`：任何 HTTP 回應都算連得上；連不上 → G5 `incomplete`。沒有宣告的目標，探針只送這一個請求。`jwt_alg_confusion` 取公鑰時仍依序嘗試標準的 JWKS 位置（見 JWT 一節），那不是宣告的內容。

靶場 `examples/vulnapp` 的宣告是 `http://127.0.0.1:8000` 那一筆（staging-blackbox 在 job 內以這個位址啟動）。`run_evals.py` 在隨機埠啟動靶場，origin 對不上，所以載入這一筆、明確傳給探針（`G5Request.profile`）。

## 工具與設定檔

| 工具 | 用途 | 設定 |
|---|---|---|
| OWASP ZAP（免費，Docker） | baseline + api-scan；注入、設定外溢、標頭 | `config/zap/api-scan.conf`（兩者共用） |
| `scripts/g5_zap.py` | ZAP JSON → G5 覆蓋與 SARIF | `config/catalogs/cwe-map.yaml`、`config/policy/blocking-policy.yaml` |
| `scripts/target_guard.py` | 探針送出前的目標授權檢查 | `config/targets.yaml` |
| `scripts/target_profile.py` | 受測服務宣告的 loader 與檢查（validate.py 也用） | `config/target-profiles.yaml`、`schemas/target-profile.schema.json` |
| `scripts/g5_auth.py` | 雙帳號動態登入（`password_login`／`oauth_client_credentials`）與靜態 JWT `exp` 過期檢查（#545） | `config/target-profiles.yaml` `auth` 區塊與環境變數憑證；登入失敗或靜態 JWT 已過期（`exp <= now + 60s`）直接記 `incomplete`（`token_expired`）且不送探針 |
| api-probes（`scripts/g5_api_probes.py`，由 `staging-blackbox.yml` 與 `run_evals.py` 執行同一份；harness 流程則由 agent 以 curl 執行，兩者覆蓋範圍不同） | 雙帳號 BOLA、JWT、SSRF、rate limit | `config/target-profiles.yaml`（受測服務宣告） |
| Burp Suite Pro（商用） | Autorize / AuthMatrix | — |
| Nuclei | 範本掃 CVE / exposure | — |
| Schemathesis / API Harvester | OpenAPI fuzzing、BOLA、rate limit | — |

## 阻擋政策

| 規則 | 層級 | CWE |
|---|---|---|
| `vibesec.g5.bola-cross-account`、`missing-session-check` | blocking（E3） | CWE-639 / CWE-287 |
| `vibesec.g5.jwt-alg-none`、`jwt-alg-confusion` | blocking（E3） | CWE-347 |
| `vibesec.g5.ssrf-metadata` | advisory（E3） | CWE-918 |
| `vibesec.g5.ssrf-internal-fetch`（能抓到 loopback canary） | blocking（E3） | CWE-918 |
| `vibesec.g5.cors-reflect-origin`（api-probes：反射 Origin + Allow-Credentials；ZAP 40040 判定較寬，見上方 CORS 段） | blocking | CWE-942 |
| `vibesec.g5.swagger-exposed`、`graphql-introspection`、`debug-stacktrace` | advisory | CWE-200 / CWE-209 |
| `vibesec.g5.missing-rate-limit` | advisory | CWE-770 |
| 缺 Token / Target / staging 未啟動 / 目標不在 `config/targets.yaml` / 受測服務宣告檔無效 / ZAP 報告缺席 | `incomplete`（已有 blocking 發現時為 `fail`，`status_reason` 列出未完成項目） | — |

## 對應控制（ASVS、CWE、LLM Top 10、MAESTRO）

| 類型 | ID |
|---|---|
| ASVS 5.0（節層級，自編；V7–V9、V13 為 vibesec-extension；對應舊版 V9 / V10 的身分 / 授權 / Session / Token 語意） | `ASVS5-V8.2` 物件層級授權（BOLA）、`ASVS5-V7.1` Session、`ASVS5-V9.1` JWT、`ASVS5-V1.3` / `ASVS5-V13.2` SSRF、`ASVS5-V13.4` 資訊外溢、`ASVS5-V3.3` CORS、`ASVS5-V2.4` / `ASVS5-V6.2` 反自動化 / 身分驗證節流 |
| CWE | `CWE-639`、`CWE-287`、`CWE-347`、`CWE-918`、`CWE-200`、`CWE-209`、`CWE-770`、`CWE-942` |
| LLM Top 10 2025 | `LLM10:2025`（rate limit 與 DoW 同源） |
| MAESTRO | `MAESTRO-L6` Security & Compliance（前端假象、單層授權） |

（控制僅以上述 catalog ID 引用；不使用 ASVS 官方需求編號。）

## 驗證方式

- **失敗通知**：閘門的問題清單由 blackbox job 的 verdict 步驟，以受信任的 `scripts/gate_verdict.py blackbox` 算出（`blackbox_health`，GLOSSARY.md「黑箱健康」；條件以程式為準）。摘要是：靶場上 G5／G6 應為 `fail` 且有 blocking，必要工具也要有執行，否則視為偵測退步；外部目標上 G5／G6 應為 `pass` 或 `not_applicable`；閘門結果缺席或不合法也算問題。這支 CLI 執行失敗時，workflow 改寫入一個問題。
  notify job（`staging-blackbox.yml`，僅 main）以 `.github/scripts/staging-issue.js` 直接使用這份清單，並另外檢查 blackbox job 的結果：失敗或取消也算有問題，清單缺席或無法解析同樣算有問題。有問題 → 開／更新追蹤 issue，恢復後自動關閉。`staging-issue.js` 不自行判定閘門狀態。

1. **缺 Token 行為**：移除 `VIBESEC_TOKEN_B` → 沒有 blocking 發現時 G5 `incomplete`（`status_reason` 說明 `has_b=False`），絕不 pass；已有 blocking 發現時 G5 `fail`，`status_reason` 以「另有未完成項目」列出缺 token（`scripts/g5_api_probes.py selftest` 驗證）。
2. **靶場正例**（`examples/vulnapp`）：bob 的 token 讀 alice 的 `/users/1/notes` 回 200 → `bola-cross-account`（修補版回 403）；`alg:none` 被接受；`/fetch?url=` 抓到 loopback canary → `ssrf-internal-fetch`（本機沒有雲端 metadata，`ssrf-metadata` 只在雲端環境可能命中；修補版在應用層回 400）；`/docs` 回 200。
3. **反例**：修復後 B 讀 A 回 404、`alg:none` 回 401、SSRF 被 egress allowlist 擋 → 對應 finding `retest_result: fixed`、`validation_status: confirmed`。
4. **只打授權目標**：`scripts/target_guard.py` 拒絕不在 `config/targets.yaml` 允許清單的主機、帶帳密的 URL、非 http/https 與雲端 metadata 位址，deny 清單優先（AGENTS.md 規則 8）；`python3 scripts/target_guard.py selftest`（由 `scripts/validate.py` 執行）覆蓋這些拒絕，並確認 repo 的清單允許本機靶場、不允許 example.com。被拒時 G5 探針（`scripts/g5_api_probes.py`）與 `scripts/g6_cost_probe.py` 都不送任何請求。
4a. **ZAP 接線**：`python3 scripts/g5_zap.py selftest` 以合成報告驗證規則對應、IGNORE 過濾、來源合併與「報告缺席 → untested」。
5. **證據留存**：blocking 發現彙整成 finding 時記 `evidence_grade: E3`（由彙整步驟填寫，見本頁「觸發時機與性質」）；原始 HTTP 交換存證（`reports/g5/*.http`）尚未實作，目前證據在 SARIF 與 gate JSON。
6. **回填白箱**：Stack Trace 洩漏的路徑在 SARIF 有對應位置；BOLA 端點能對回 G4 的 `missing-owner-filter` finding。
