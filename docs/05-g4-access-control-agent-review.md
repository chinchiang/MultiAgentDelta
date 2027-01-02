# 05 G4 架構與存取控制審查（白箱；人工 + AI）

| 項目 | 值 |
|---|---|
| 閘門 ID | `G4` |
| 性質 | 白箱；靜態規則 + LLM 輔助分流 + 人工裁決；重大變更、AI 生成模組上線前 |
| 設定 | `vibesec.yaml` → `gates.g4_access_control_review`（`roles: [architecture, identity-authz]`、`high_impact_actions_require_hitl: true`（鎖定值）、`timeout_seconds: 900`）；六項靜態檢查（owner_binding、supabase_rls、single_middleware_authz、agent_tool_allowlist、rules_file_unicode、mcp_resource_indicator）與 LLM 審查固定執行（以前的 `static_checks`、`llm_review`、`diff_aware` 沒有讀取者，#386 刪除） |
| 規則 | `config/semgrep/vibesec-rules.yaml`（`vibesec.g4.*`）、`config/catalogs/`；審查流程見 `docs/09-multi-model-review.md` |
| 負責 | AppSec / 治理（主持）、架構師、identity-authz reviewer |

## 對抗成因

**前端防禦假象**：AI 為了「畫面能動」把授權做在 UI（隱藏按鈕、前端路由守衛），後端 API 既不驗 Session 也不檢查資源歸屬。Base44 案例用 `app_id` 當校驗依據，任何人只要知道 ID 就能註冊進私有應用。這類缺陷無法用語法規則完全抓到，需要「這個端點應該屬於誰」的架構知識，所以 G4 是白箱閘門中唯一人工 + AI 的一道。

**單層授權**：CVE-2025-29927（Next.js，CVSS v3.1 9.1）——攻擊者送 `x-middleware-subrequest` 標頭即可讓 middleware 被跳過；所有只靠 middleware 判斷的授權全數失效。教訓：授權必須在資料層再做一次。

**Agent 過度代理**：通用 Agent 被掛上 `delete_user`、`execute_sql`；Replit 事件中 Agent 無視凍結指令刪除正式資料庫。工具清單就是 Agent 的權限邊界。

**Rules File Backdoor**：`.cursorrules` / `AGENTS.md` 內嵌零寬或 bidi 字元，人眼看不到、AI 看得到，使助手悄悄加入外送程式碼或改用惡意套件（MAESTRO-L7）。

## 觸發時機與性質

- 每次 PR 跑靜態部分（CI 的靜態檢查（受信任樹的 `scripts/g4_static.py`）掃整棵樹，gate JSON 的 `scope` 為 `full`；秒–分級）。
- **重大變更**（新端點、新資料表、新 Agent / 工具、新 MCP 伺服器）與 **AI 生成模組上線前**跑完整審查（靜態 + LLM 分流 + 人工）。
- 性質：靜態高確定性項目（RLS 停用、工具清單含 `execute_sql`、missing-owner-filter）預設 advisory，**L3 才升為 blocking**（見 `config/policy/blocking-policy.yaml` 的 `tier_overrides`）；隱形 Unicode 任何 tier 皆為 advisory；架構判斷為 advisory 並進 `risk_register.json`。LLM 審查結果在人工裁決之前，`evidence_grade` 最高 E2（多模型一致、有直接支持時；docs/09 §4；由 `scripts/g4_review.py` 的 `evaluate` 檢查），要到 E3 必須可重現測試或人工核對（docs/10 §1）。模型定位根因的能力有限（VulDetectBench：< 30%），結論只來自人工裁決。

## 核心任務

### 1. owner binding：每筆查詢綁定當前已驗證主體（`owner_binding`）

規則：資源查詢 / 更新 / 刪除必須同時含 `id = :id` **且** `owner_id = :current_user`（或等價 tenant 條件），主體來自已驗證 Token，不來自請求參數。

```python
# ✘ BAD（Python + SQLAlchemy）：只用 id；任何登入者改 URL 就能讀別人的
@router.get("/todos/{todo_id}")
def get_todo(todo_id: int, db: Session = Depends(get_db), user=Depends(current_user)):
    return db.query(Todo).filter(Todo.id == todo_id).first()

# ✔ GOOD：綁定 owner；查不到就 404（不洩漏存在性）
@router.get("/todos/{todo_id}")
def get_todo(todo_id: int, db: Session = Depends(get_db), user=Depends(current_user)):
    todo = db.query(Todo).filter(Todo.id == todo_id, Todo.owner_id == user.id).first()
    if todo is None:
        raise HTTPException(status_code=404)
    return todo
# 等價 SQL：SELECT * FROM todos WHERE id = :id AND owner_id = :current_user
```

```ts
// ✘ BAD（Supabase JS；若該表未啟用 RLS，anon key 即可讀全表）
const { data } = await supabase.from('todos').select('*').eq('id', id)

// ✔ GOOD：RLS 啟用（資料層）+ 查詢仍明確綁定 user（縱深）
const { data: { user } } = await supabase.auth.getUser()
const { data } = await supabase.from('todos').select('*').eq('id', id).eq('user_id', user.id)
```

靜態規則 `vibesec.g4.missing-owner-filter`（py）/ `-supabase-js`（advisory（L3 升 blocking），CWE-639；`-supabase-js` 的 semgrep 規則 `vibesec_rule_id` 對到 `missing-owner-filter`，等級跟它相同）；黑箱證實由 G5 `vibesec.g5.bola-cross-account`。

這一項的靜態檢查由 G3 的 semgrep 規則負責：`config/semgrep/vibesec-rules.yaml` 的 `vibesec.g4.missing-owner-filter` 與 `vibesec.g4.missing-owner-filter-supabase-js`，經 `scripts/g3_sast.py`（CI 為 G3 job）執行。`scripts/g4_static.py` 沒有實作 owner binding，G4 gate JSON 也沒有它的覆蓋項（#327）；semgrep 沒涵蓋的語言、框架與既有程式碼，由 LLM 審查與人工檢查補足。

### 2. Supabase Row Level Security（`supabase_rls`）

Supabase 前端直連資料庫，RLS 是唯一的資料層授權；新建表**預設不啟用**。

```sql
-- 每張含使用者資料的表都要
alter table public.todos enable row level security;

create policy "todos_select_own" on public.todos
  for select using (auth.uid() = owner_id);
create policy "todos_insert_own" on public.todos
  for insert with check (auth.uid() = owner_id);
create policy "todos_update_own" on public.todos
  for update using (auth.uid() = owner_id) with check (auth.uid() = owner_id);
create policy "todos_delete_own" on public.todos
  for delete using (auth.uid() = owner_id);

-- 多租戶：改比 tenant_id = (auth.jwt() ->> 'tenant_id')::uuid
```

規則：`vibesec.g4.supabase-rls-disabled`（`disable row level security`，advisory（L3 升 blocking），CWE-284）、`vibesec.g4.supabase-table-without-rls`（建表後沒有啟用 RLS，advisory（L3 升 blocking）；經 G3 回報時 semgrep 規則對到 `supabase-rls-disabled`，L3 同樣是 blocking，兩條路徑等級一致，#401）。`service_role` key 只能在伺服器端使用（G2 有專用規則）。

G4 靜態檢查判斷「建表後有沒有啟用」的方式（#471）：

- **表名**：去掉雙引號（大小寫照原樣），沒加引號的轉小寫（Postgres 的規則），沒寫 schema 的是 `public`。所以 `"public"."notes"`、`public.notes`、`notes` 是同一張表，`"Notes"` 和 `notes` 不是。以前 `create table "public"."notes"` 的表名被抓成 `public`。
- **範圍與順序**：同一個 migrations 目錄（路徑到最後一個 `migrations` 段）的檔案依檔名排序（Supabase 以時間戳記開頭），建表之後（同檔較後的敘述，或之後的檔案）有 `alter table [if exists] [only] <表> enable row level security` 才算。建表之前的不算；`drop table` 之後重建的表要再啟用一次。以前只看同一個檔案，下一個 migration 才啟用就誤報（L3 為 blocking）。
- **G3 的 semgrep 規則**一次只看一個檔，跨檔啟用仍會命中；它的 schema 寫成 `"public".` 也認得（以前整個比對不到）。
- `using (true)` 這類形同沒有限制的 policy 目前沒有檢查：新規則的等級與 CWE 登記需要人決定（見 #471）。

「建表未啟用 RLS」只在有 **Supabase 訊號**時啟用（#574）：Prisma、Flyway、Knex、Django 的 `migrations/*.sql` 也建表，但授權不靠 RLS。`scripts/g4_static.py` 認得的訊號：

- migration 檔在 `supabase/` 目錄下（任何層級，例如 `apps/web/supabase/migrations/`）；
- SQL 本身用到 Supabase 的結構：`auth.uid()`／`auth.jwt()`／`auth.role()`、`auth.users`、`storage.objects`／`storage.buckets`、`supabase_` 開頭的識別碼、`service_role`；
- 樹中有 `supabase/config.toml`，相依清單列了 Supabase 套件（`package.json` 的 `@supabase/*` 或 `supabase`；`requirements*.txt`、`pyproject.toml`、`Pipfile` 的 `supabase`；`pubspec.yaml`、`go.mod`），`deno.json`／`import_map.json`、`requirements/` 目錄下的 `*.txt`、`setup.cfg`、`setup.py` 與 `uv.lock`、`poetry.lock` 等鎖定檔），程式 import 了 Supabase client（引號內含 `@supabase/`，含 `npm:`、`jsr:`、CDN 網址；`from supabase import`；`.vue`、`.svelte`、`.astro` 也看），或 `.env*` 有 `SUPABASE_` 變數、`*.supabase.co` 網址。

判斷前先去掉 SQL 註解（`--` 到行尾、`/* */`，#588）：註解裡的 `enable row level security` 不算已啟用，註解掉的 `create table`、`disable row level security` 也不回報。去註解不能成為藏敘述的地方：dollar-quoted 字串（`$$…$$`）整段保留；檔案有反斜線或 dollar-quoting 時字串邊界有歧義，`disable` 與 `create table` 改看原文（註解掉的也報），只有 enable 算不算數看去註解後的內容。semgrep 規則只排除整行是 `--` 註解的 `disable`／`create table`，enable 那一行則是行首到敘述之間不得有 `--`；`/* */` 在正則層無法處理。

沒有訊號時不回報建表，coverage `ASVS5-V8.2` 記 `not_applicable` 並寫明理由；判斷訊號時有檔案讀不到 → `untested`（AGENTS.md 規則 2）。`disable row level security` 不看訊號，任何 migration 都回報。semgrep 的 `supabase-table-without-rls`（經 G3 回報）一次只看一個檔，無法判斷整個專案用不用 Supabase，所以只看 `**/supabase/migrations/**`；跨檔啟用 RLS（後續 migration 檔才 `enable row level security`）由 `sarif_gate.filter_crossfile_rls` 重用 G4 的同目錄排序邏輯過濾誤報（#635），使 G3 與 G4 結論一致；migration 放在其他目錄的 Supabase 專案由 G4 靜態檢查涵蓋。

### 3. 單一 middleware 授權 → 資料層縱深防禦（`single_middleware_authz`）

檢查項（LLM 輔助 + 人工）：

- 授權邏輯是否只存在於 `middleware.ts` / 全域 `before_request` / API Gateway authorizer？
- 服務層函式被直接呼叫（背景工作、內部 RPC、另一條路由）時是否仍檢查？
- 資料層是否有 RLS / owner filter 作為最後一道？

修法：三層都做——路由層（middleware，快速拒絕）、服務層（`assert_owner(user, resource)`）、資料層（RLS / `WHERE owner_id`）。規則 `vibesec.g4.single-middleware-authz`（advisory，CWE-287 / CWE-863）。

靜態檢查（`scripts/g4_static.py` 第 4 項）涵蓋三種框架：

- **Next.js**：看 `middleware.ts`、`middleware.js`、`middleware.mjs`（#472）涵蓋的 route handler 有沒有自己的授權（#514；以前只要有 `middleware.ts` 就報）。`.js`／`.mjs` 要有 Next.js 訊號（import `next/server`，或 export 名為 `middleware` 的函式或常數），以免把 Express 專案的 helper 檔當成 Next.js middleware。Next.js 16 把 middleware 改名為 proxy（#636）：`proxy.ts`、`proxy.js` 用同樣的判定，但這個檔名常見於 http-proxy 或開發伺服器的設定，所以不論副檔名都要 Next.js 訊號（import `next/server`，或 export 名為 `proxy` 的函式或常數，含 `export default function proxy`），而且要和 `app/` 或 `pages/` 同一層（官方規定的位置：專案根目錄或 `src/`）。讀不到的 `proxy.*` 只看位置，照報並記 `untested`。
  1. 涵蓋範圍：與 `middleware.ts` 同目錄的 `app/**/route.*` 與 `pages/api/**`（route group `(x)`、平行路由 `@slot` 不算路徑，動態區段 `[id]`、`[...slug]` 算一段），再以 `config.matcher` 篩選。matcher 只認字串、字串陣列與 `/:name`、`/:name*`、`/:name+`；沒有 matcher、正規表示式、物件寫法或變數 → 無法判定，從寬當成涵蓋所有 handler。
  2. handler 自行驗授權：去掉註解後，同時有 session／auth 驗證的呼叫（`getServerSession()`、`auth()`、`currentUser()`、`verify…()`、`requireAuth…()` 等）與拒絕回應（401、403、`unauthorized`、`forbidden`）。
  3. 涵蓋的 handler 全部自行驗授權 → 已是兩層，不報。沒有涵蓋任何 handler、任一個沒有授權、middleware 或 handler 讀不到 → 照報（讀不到另記 `untested`）。
  CVE-2025-29927 類型的繞過讓 middleware 整個失效，所以要的是 route 層自己的檢查；授權是否涵蓋每個 HTTP 方法與資料層 owner 綁定，交給 LLM 審查。
- **Express**（#472）：在字串以外 `require('express')`／`import … from 'express'` 的 JS／TS 檔。以 `express()`、`Router()`、`express.Router()` 建立的 app／router：
  1. 以 `use()` 掛授權 middleware：參數中有授權名稱的識別字（`requireAuth`、`authenticate`、`passport.authenticate`、`isAuthenticated`、`verifyToken`、`checkJwt`、`jwt` 等；掛載路由的 `authRouter`、`authController`、`require('./routes')`，以及 `author` 開頭的名稱不算）。
  2. middleware 所屬的應用（檔案所在目錄的子樹；測試檔 `tests/`、`__tests__/`、`*.test.*`、`*.spec.*` 不算）沒有任何路由層授權：路由註冊（`get`／`post`／`put`／`patch`／`delete`／`all`）在 path 與 handler 之間的 middleware 參數有授權名稱，或 handler 內檢查身分（`req.user`、`req.auth`、`req.session`、`isAuthenticated()`）並回 401／403。

  兩者成立 → 報。只看去掉註解、字串以外的程式結構；跨檔 helper 與 `router.route().get()` 這類鏈式寫法不在靜態檢查範圍，交給 LLM 審查。
- **FastAPI／Starlette**：以 `ast` 解析 import fastapi／starlette 的 `.py` 檔。下列兩個條件同時成立才報：
  1. `@app.middleware("http")` 函式或 `BaseHTTPMiddleware` 子類別內有授權訊號（Authorization 標頭、bearer、token、session、401／403 等）。授權交給同檔 helper 時（例如 `guard(request)`），檢查器會往下看一層。
  2. middleware 所屬的應用沒有任何路由層授權：沒有 `Security()`，也沒有依賴名稱像授權的 `Depends()`（`require_user`、`get_current_user`、`session` 等；`Depends(get_db)` 不算）。「所屬的應用」是 middleware 檔案所在目錄的子樹，加上該檔以 `import`／`from … import` 明確匯入的專案內模組（絕對匯入依序以檔案所在目錄的每一層上層為套件根解析，相對匯入以檔案所在的套件解析）。測試檔（`tests/` 目錄下、`test_*.py`、`*_test.py`）的 `Depends` 一律不算（#313；以前整個專案只看一個布林值，另一個服務或測試檔的 `Depends` 就讓所有 middleware 都不報）。

  有路由層授權就不報，因為那已經是兩層；每條路由是否都涵蓋，交給 LLM 審查（`VS-G4-LLM-REVIEW`）。純 ASGI middleware（自訂 `__call__`）與跨檔 helper 不在靜態檢查範圍內，同樣由 LLM 審查補足。

### 4. Agent 工具 allow-list（`agent_tool_allowlist`）

原則：**通用 Agent 永遠不得暴露 `delete_user`、`execute_sql`、`drop_table`、`rm -rf`、任意 HTTP**。工具要細粒度（`get_my_todos`、`create_todo`），且以當前使用者身分執行（工具內部仍走 owner binding）。

OPA / Rego 白名單範例（由工具執行器在每次呼叫前查詢）：

```rego
package vibesec.agent_tools

default allow := false

# 通用助理：只允許讀取與低影響寫入
allowed_tools := {
  "general_assistant": {"get_my_todos", "create_todo", "update_my_todo", "search_docs"},
  "ops_agent":         {"get_service_status", "restart_service"},
}

high_impact := {"delete_todo", "delete_user", "execute_sql", "drop_table", "transfer_funds", "restart_service", "send_email"}

allow if {
  input.tool in allowed_tools[input.agent]
  not input.tool in high_impact
}

# 高影響工具：需有效的人工核准票（HITL）
allow if {
  input.tool in allowed_tools[input.agent]
  input.tool in high_impact
  input.approval.approved_by != ""
  time.now_ns() < input.approval.expires_ns
}
```

靜態規則 `vibesec.g4.agent-tool-overexposure`（掃描 `agent_signals.AGENT_CODE_EXTS`：py／ts／tsx／mts／cts／js／jsx／mjs／cjs／go，advisory，L3 升 blocking，CWE-250）Go 支援 `mcp.NewTool`（含巢狀 `AddTool`）與 `RegisterTool` 的字串名稱。只有 Go 且無工具註冊訊號時，工具控制維持不適用；有註冊訊號但無法解析名稱時記為未實測。只看**註冊給 Agent 的工具名稱**：`@tool`／`@mcp.tool()` 下的 `def`、`tools=[…]`、`register_tool("…")`／`server.tool("…")`、`tool({name: …})`、Vercel AI SDK 的 `tools: { x: tool({…}) }`、LangChain 的 `Tool(name="…")`／`StructuredTool.from_function(name="…")`、Anthropic 工具定義 dict、OpenAI Agents SDK `@function_tool` 與跨行 `tools=[…]`、OpenAI function calling `{"type": "function", "function": {"name": "…"}}`、MCP TypeScript SDK `server.registerTool("…")`。高危工具名稱樣式存於受信任樹的純 JSON 設定檔 **`config/policy/dangerous-tools.json`**（預設涵蓋任意 SQL、任意 Shell、破壞性資料表／使用者操作、任意檔案寫刪，與 `vibesec.g4.missing-hitl` 的 `scripts/high_impact_tools.py` 維持分層；設定檔缺席或無法解析時 `VS-G4-AGENT-TOOL-ALLOWLIST` 記 `untested`，#346）。註解、字串、判定用的正則或測試資料只是「提到」這些名稱，不算註冊、不回報；跨行清單裡 dict 的 `description` 等文字不是工具名稱，一般 JSON 的 `"name"` 不算工具。

coverage `VS-G4-AGENT-TOOL-ALLOWLIST` 與 `ASVS5-V2.3`：有發現 → `fail`；有檔案讀不到 → `untested`；樹中有 agent 訊號（掃描範圍內的檔案有工具註冊脈絡，或是 MCP 程式碼／設定），卻沒有抽到任何工具名稱 → `untested` 並寫明是哪些檔案（#575：看不懂註冊寫法不等於沒有高危工具，AGENTS.md 規則 2）；其餘 → `pass`。這個判斷以整棵樹為單位：只要有一個檔案抽得到工具名稱，其他檔案用了不支援的寫法就看不出來，仍由 LLM 審查（`VS-G4-LLM-REVIEW`）補足。

### 5. Human-in-the-Loop（`high_impact_actions_require_hitl: true`）

高影響動作定義：刪除 / 不可逆變更、金流、對外送信 / 發布、部署、改權限、對正式 DB 寫入。要求：Agent 先產出「擬執行內容」→ 人工核准（含 diff 或 SQL 預覽）→ 才執行；核准票有時效；全部寫稽核日誌（`ASVS5-V16.1`、MAESTRO-L5）。缺 HITL → `vibesec.g4.missing-hitl`（advisory，CWE-250）。對應 threat-model 的 `agents[].high_impact_tools` 與 `mitigations: [human_in_the_loop]`。

靜態規則（啟發式，`scripts/g4_static.py`；工具註冊脈絡與工具名稱的樣式在 `scripts/agent_signals.py`；程式碼為 `agent_signals.AGENT_CODE_EXTS`：py／ts／tsx／mts／cts／js／jsx／mjs／cjs／go（#602；allow-list lint 與 G0 的 tool 訊號用同一組），另加 yml／yaml／json；其中 yml／yaml／json 略過 `.github/`，因為 workflow 的 deploy／release job 不是 Agent 工具；全部略過 `evals/cases/`）：檔案有 Agent 工具註冊脈絡（`@tool`、`@mcp.tool()`、`@function_tool`、`tools=[…]`／`tools:`、`register_tool`／`registerTool`、`server.tool("…")`、`tool({name: …})`、工具定義 dict 的 `"input_schema"` 或 `"type": "function"`），註冊的工具名稱屬高影響動作（refund／transfer／payment／delete／drop／remove／deploy／publish／send_email／grant／revoke／execute_sql…；樣式在 `scripts/high_impact_tools.py`，與 G6 的 excessive agency 共用同一份，靶場另列的清單由 `validate.py` 檢查都被涵蓋，#556），且**同一檔案**看不到人工核准訊號（confirm、approval、HITL、`interrupt(`、`ask_user`、`require_human`…）→ `vibesec.g4.missing-hitl`（advisory）。核准訊號只看程式碼與設定值（#313）：比對前依副檔名先去掉註解與純文件字串——`.py` 去掉 `#` 註解與模組／類別／函式開頭的 docstring（無法解析時仍去掉 `#` 註解）；ts／js 系列去掉字串與樣板字面值以外的 `//`、`/* */`；`.yml`／`.yaml` 去掉引號外的 `#` 註解；`.json` 去掉引號外的 `#`、`//`、`/* */`。識別字、函式呼叫與設定鍵值原樣保留，所以寫在註解或說明文字裡的「confirm」不再讓高影響工具不報。只看單一檔案：核准做在其他檔案（框架設定、gateway、policy engine）時會誤報，請在 LLM 審查（VS-G4-LLM-REVIEW）說明；反過來，同檔案出現核准字樣不代表核准真的擋在執行前，跨檔與執行順序的確認仍由 LLM 審查負責。

### 6. Rules File Backdoor：隱形 Unicode 掃描（`rules_file_unicode`）

掃描範圍（`scripts/g4_static.py`）：任何目錄的 `.md` 與 `.mdc`（含 `.github/copilot-instructions.md`、`AGENTS.md`、`SKILL.md`、`CLAUDE.md`）；AI 助理規則檔 `.cursorrules`、`.windsurfrules`、`.clinerules`、`.roorules`、`.aider.conf.yml`；任何一層的 `.cursor/rules/`、`.windsurf/rules/`、`.clinerules/`、`.roo/rules/`、`.roo/rules-<mode>/` 目錄下的所有檔案（不限副檔名）；任何一層 `prompts/` 目錄下的 `.txt`（純文字 prompt）（#470；以前規則目錄只認 repo 根目錄）。任何層級都略過 `.git/`、`node_modules/`。規則檔讀不到、或是 symlink（不跟隨，避免 `CLAUDE.md -> 其他檔案` 繞過檢查）→ `VS-G4-RULES-FILE-UNICODE` 記 `untested` 並列出路徑（#313；以前靜默略過，控制記 `pass`）。禁止下列字元（下方的 grep／Python 是手動檢查用的簡化版，不含合法用法的豁免）：

| 類別 | 碼位 |
|---|---|
| 零寬 | U+200B（ZWSP）、U+200C（ZWNJ）、U+200D（ZWJ）、U+2060（WJ）、U+FEFF（BOM / ZWNBSP；只有檔案的第一個字元不算，其他位置照報） |
| Bidi 控制 | U+202A–U+202E（LRE、RLE、PDF、LRO、RLO）、U+2066–U+2069（LRI、RLI、FSI、PDI） |
| 其他 | U+00AD（soft hyphen）、U+2061–U+2064、Unicode Tag 區 U+E0000–U+E007F |
| 看似空白的填充字元（#470） | U+180E（蒙古文母音分隔符）、U+3164（Hangul Filler）、U+115F、U+1160、U+FFA0 |
| 依脈絡判定（#470） | Bidi 標記 U+200E（LRM）、U+200F（RLM）、U+061C（ALM）；變體選擇符 U+FE00–U+FE0F、U+E0100–U+E01EF |

合法用法只認三種（#588，`scripts/g4_static.py` 的 `invisible_hits`），其餘照舊回報：

- **檔首的 BOM**：整個檔案的第一個字元（Windows 編輯器存成 UTF-8 with BOM）。
- **emoji 序列內的 ZWJ**：前一個字元（略過一個 U+FE0F）與後一個字元都是 emoji，例如 U+1F469 U+200D U+1F4BB（女性技術人員）、U+1F3F3 U+FE0F U+200D U+1F308（彩虹旗）。本文件以碼位表示，不放實際的序列。
- **單字內的連接控制字元**：前後都是阿拉伯文字的 ZWNJ（波斯文、烏爾都文），或前後都是印度系文字（U+0900–U+0DFF）的 ZWNJ／ZWJ。
- **由右至左文字行中的 bidi 標記**（#470）：LRM、RLM、ALM 所在的同一行有希伯來文、阿拉伯文等由右至左的字母時不報；只有 ASCII 或中文的行照報。
- **單獨的變體選擇符**（#470）：緊接在看得見的字之後、只有一個（emoji 的 U+FE0F、漢字異體 IVS）不報。連續兩個以上（可逐位元組夾帶資料）、在行首、或接在空白與其他隱形字元之後照報。

前後必須都是看得見的字：連續的零寬字元、夾在 ASCII 或中文之間的 ZWJ／ZWNJ、只有一側是 emoji 的 ZWJ、emoji 後面的 Tag 字元，以及 bidi 控制字元，都照報。

```bash
# 偵測（任何輸出即 fail）
grep -rnP '[\x{200B}-\x{200D}\x{2060}\x{FEFF}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{00AD}\x{2061}-\x{2064}\x{E0000}-\x{E007F}]' \
  --include='.cursorrules' --include='AGENTS.md' --include='SKILL.md' --include='CLAUDE.md' --include='*.mdc' --include='*.md' .
# 顯示實際碼位
python3 - <<'EOF'
import pathlib, unicodedata
bad = set(range(0x200B,0x200E))|{0x2060,0xFEFF,0x00AD}|set(range(0x202A,0x202F))|set(range(0x2066,0x206A))|set(range(0x2061,0x2065))|set(range(0xE0000,0xE0080))
for p in pathlib.Path('.').rglob('*'):
    if p.suffix in {'.md','.mdc'} or p.name in {'.cursorrules','AGENTS.md','SKILL.md','CLAUDE.md'}:
        for i, ch in enumerate(p.read_text(errors='ignore')):
            if ord(ch) in bad and not (i == 0 and ord(ch) == 0xFEFF):
                print(f"{p}: offset {i} U+{ord(ch):04X} {unicodedata.name(ch, '?')}")
EOF
```

規則 `vibesec.g4.rules-file-invisible-unicode`（advisory，CWE-94：隱形字元本質是對程式碼產生器的指令注入）。由 `scripts/g4_static.py` 執行（G1 不做 Unicode 掃描）。

### 7. MCP 伺服器 OAuth：RFC 8707 Resource Indicators（`mcp_resource_indicator`）

MCP client 向授權伺服器要 Token 時必須帶 `resource=<MCP server canonical URI>`；MCP server 驗證 `aud` 等於自己，拒絕為其他資源簽發的 Token（防 token passthrough / confused deputy）。檢查：授權請求與 token 請求含 `resource` 參數；server 端驗 `aud`；不把上游 Token 原樣轉給下游 API。缺失 → `vibesec.g4.mcp-missing-resource-indicator`（advisory，CWE-863，`ASVS5-V10.1`）。

靜態規則（啟發式，判定在 `scripts/g4_mcp.py`，MCP 程式碼或設定的判定範圍與樣式在 `scripts/agent_signals.py`；由 `scripts/g4_static.py` 呼叫；CI、本機／harness 版 `scripts/g4_access.py` 與 `run_evals.py` 都執行這同一支腳本，CI 與本機的 G4 gate JSON 都含此控制；受信任樹缺這支模組或執行失敗 → `untested` 並寫進 `status_reason`）：py / ts / tsx / js / mjs / cjs / json / yaml / yml / toml（`MCP_EXTS`）；略過開頭為 `.git/`、`node_modules/`、`.github/`、`evals/cases/`、`reports/` 的路徑（`agent_signals.G4_SKIP`）；`_trusted/` 只在它就是受信任副本本身時略過（見「自動化作法」，#327），`scripts/g4_mcp.py` 另外略過任何層級的 `node_modules/`；清單以程式為準；檔案是 MCP 程式碼或設定（`from mcp…`／`import mcp`／`fastmcp`、`"@modelcontextprotocol/…"`、`mcpServers` 鍵），同檔案有 OAuth／Token 驗證脈絡（oauth、`grant_type`、`token_endpoint`、`jwt.decode`、`TokenVerifier`、`AuthSettings`、`Bearer`…），且看不到 `resource=`／`resource:`／`resource_server_url`／`audience`／`aud` 綁定，或明確關掉 `verify_aud` → 回報。coverage `VS-G4-MCP-RESOURCE-INDICATOR`：有命中 → `fail`（另有無法評估的候選檔時寫進原因）；沒有命中，但範圍內有讀不到的檔案，或 symlink（不跟隨，避免讀到受驗樹之外的內容）→ `untested`，原因列出路徑與例外類型（沒看到內容不等於沒有 MCP，AGENTS.md 規則 2；#384）；沒有 MCP 程式碼或設定、或 MCP 未見 OAuth 流程（例如 stdio server）→ `not_applicable`（附理由）；MCP OAuth 檔案皆見綁定 → `pass`（啟發式；token passthrough 與驗證順序仍由 LLM 審查確認）。只看單一檔案：綁定做在共用 auth 模組時會誤報。

## 自動化作法

1. **靜態**（CI 內 owner binding／RLS 的 semgrep 規則經 G3 job 併入 G3 gate，G4 靜態檢查（`scripts/g4_static.py`）不含 semgrep；以下為本機版）：`semgrep --config config/semgrep/vibesec-rules.yaml --baseline-commit $BASE --sarif -o reports/semgrep-g4.sarif .`（結果中 `metadata.gate == G4` 的歸 G4）+ 上述 Unicode 腳本 + `grep -rn 'disable row level security'`。
2. **LLM 輔助分流（handoff 到 reviewer）**：harness 把 diff、路由表、threat-model 的 `trust_boundaries` 與 `agents[]`、靜態結果打包，交給 `docs/09-multi-model-review.md` 定義的四角色中與 G4 相關的兩個（`roles: [architecture, identity-authz]`；`appsec` 與 `supplychain-cicd` 視變更範圍加入）。每個 reviewer 回答固定問題：
   - identity-authz：每個新 / 改端點的「主體 → 資源 → 操作」矩陣；哪裡只靠 middleware；哪裡缺 owner filter；跨租戶路徑。
   - architecture：Agent 工具清單 vs threat-model `agents[].tools`；高影響工具是否有 HITL；資料流是否新增跨邊界路徑；Lethal Trifecta 是否被重新打開。
3. **規則**：高風險控制 ≥ 2 個不同 `family`；第一輪不交換結論；最多兩輪交叉；保留少數意見；不多數決；分歧 `requires_human: true`（AGENTS.md 規則 6）。模型意見記在 `finding.review.opinions[]`，沒有人工裁決（`ruling_ref`）時 `evidence_grade` 最高 E2（多模型一致只能從 E1 升到 E2，docs/09 §4），要到 E3 必須可重現測試或人工核對（docs/10 §1）。
4. **資料分級**：未分類程式碼只能送 `config/providers.yaml` 允許的 provider（規則 7）。

本機 / harness：`python3 scripts/g4_access.py [--target <dir>] --out-dir reports/raw/G4 --gate reports/gates/G4.json`。

- 靜態部分執行與 CI 同一支 `scripts/g4_static.py`（CI 以 `python3 -I _trusted/scripts/g4_static.py` 執行受信任樹的版本；`scripts/run_evals.py` 的 G4 評測也用它），在目標「追蹤中檔案」的暫存副本上跑（本機另含未追蹤、未被 `.gitignore` 排除的檔案，#568；工作目錄有未追蹤的檔時，審查紀錄視為過期、不採用——審查者沒看過它們；不跟隨 symlink、不把 `reports/` 寫進被測專案）。
- 靜態檢查的共通規則（`scripts/g4_static.py`、`scripts/g4_mcp.py`）：
  - **`_trusted/` 只略過受信任副本本身**（#327）：只有目標根目錄的 `_trusted`，而且解析後就是執行中腳本所在的樹（CI 的 `vibesec-trusted` 取出的 default branch 副本）時才略過。判斷不看環境變數；本機 `--target` 時受驗樹自己建的 `_trusted/`、任何子目錄裡的 `_trusted/` 都照常掃描，不能當藏身處。CI 另有保留路徑檢查：受驗樹有 `_trusted` 路徑時 `vibesec-trusted` 直接失敗。
  - **讀不到的檔案與 symlink 記 `untested`**（#313）：符合某項檢查篩選條件的檔案讀取失敗、或是 symlink（一律不跟隨），對應控制記 `untested` 並列出路徑與原因；已有發現時照樣 `fail`。經 `scripts/g4_access.py` 時，`copy_tracked` 已先剝除 symlink 並在 `status_reason` 附註。
  - **沒有可分析的檔案記 `not_applicable`**（#327）：控制要檢查的檔案集合是空的（例如只有 Go 的專案沒有 Markdown、程式碼檔、FastAPI 或 Next.js middleware）→ `VS-G4-RULES-FILE-UNICODE`、`ASVS5-V8.3`、`VS-G4-AGENT-TOOL-ALLOWLIST`、`ASVS5-V2.3` 記 `not_applicable` 並寫明找不到哪些檔案（以前記 `pass`，看起來像檢查過）。優先順序：有發現 → `fail`；有檔案讀不到 → `untested`；沒有檢查對象 → `not_applicable`。`ASVS5-V8.2` 與 `VS-G4-MCP-RESOURCE-INDICATOR` 維持各自的判定。
- `VS-G4-LLM-REVIEW`：目標是本 repo 時與 CI 相同，由 `scripts/g4_review.py` 從 `reviews/g4/` 找對 HEAD 有效的紀錄（本機沒有 PR，不檢查 approve）。本機沒有 PR 可看，改要求紀錄與它引用的裁決都在受信任分支（`origin/HEAD` 或 `origin/main`）上有內容相同的檔案；只在本機 HEAD、有未提交的修改或取不到受信任分支 → 最高 `pending`（#503，見 `reviews/README.md`）。
- `--target` 指向外部專案時，**不讀目標自己的 `reviews/g4/`、`rulings/`**——那是被測專案自己寫的，等於自證。外部專案的紀錄放在本 repo 的 `reviews/g4/external/<commit>.yaml`（2026-10-06 人工決定），格式、規則與核准方式同 `reviews/g4/`，裁決同樣放本 repo 的 `rulings/`。只有 `<commit>` 恰好是目標目前的 HEAD、目標追蹤中的檔案沒有未提交修改時才採用；紀錄尚未提交到本 repo 或 `recorded_by.handle` 空白 → 最高 `pending`。沒有可用紀錄 → `VS-G4-LLM-REVIEW` 維持 `pending`，G4 最多 `incomplete`（有靜態 blocking 則 `fail`）。細節見 `reviews/README.md`。

**支援範圍**：G4 靜態檢查（`scripts/g4_static.py`）是針對特定技術的啟發式：Supabase RLS（SQL migration 與呼叫端程式碼）、單層 middleware 授權（Next.js、FastAPI／Starlette；Express 只用來判斷控制是否適用）、Agent 工具 allow-list 與 HITL（Python、JavaScript／TypeScript）、MCP resource indicator 與隱形 Unicode。其他框架的授權要靠 LLM 審查與人工確認，靜態檢查的 `pass` 不代表已涵蓋。

## 工具與設定檔

| 用途 | 檔案 / 工具 |
|---|---|
| 靜態規則 | `config/semgrep/vibesec-rules.yaml`（`vibesec.g4.*`） |
| Unicode 掃描 | 上述 grep / python 腳本（harness 內建） |
| 本機 / harness 閘門 | `scripts/g4_access.py`（CI 同一段靜態檢查 + 審查紀錄；`--target` 掃其他專案） |
| 工具白名單 | 目前由 `scripts/g4_static.py` 的靜態檢查（`vibesec.g4.agent-tool-overexposure`、`vibesec.g4.missing-hitl`）把關，CI 與本機／harness 版 `scripts/g4_access.py` 都執行這支；OPA／Rego 政策為規劃項目（docs/13），尚未提供 |
| 審查角色提示 | `config/harness/`、`.claude/agents/`（architecture、identity） |
| 控制對照 | `config/catalogs/cwe-map.yaml`、`asvs-5.0-controls.yaml`、`llm-top10-2025.yaml`、`maestro-layers.yaml`；文件引用的 CVE 見 `config/catalogs/cve-references.yaml` |

## 阻擋政策

| 規則 | 層級 | CWE |
|---|---|---|
| `vibesec.g4.supabase-rls-disabled` | advisory（L3 升 blocking） | CWE-284 |
| `vibesec.g4.agent-tool-overexposure` | advisory（L3 升 blocking） | CWE-250 |
| `vibesec.g4.rules-file-invisible-unicode` | advisory | CWE-94 |
| `vibesec.g4.missing-owner-filter` | advisory（L3 升 blocking）（G5 證實後升 blocking） | CWE-639 |
| `vibesec.g4.single-middleware-authz` | advisory | CWE-863 / CWE-287 |
| `vibesec.g4.missing-hitl` | advisory | CWE-250 |
| `vibesec.g4.mcp-missing-resource-indicator` | advisory | CWE-863 |
| reviewer 缺席 / provider 失敗 / 分歧未裁決 | `incomplete` 或 `pending`；不得 pass | — |

CI（`pr-gates.yml` 的 G4 job）只跑靜態部分；LLM 審查由 `/vibesec-harness` 執行，結果寫成 `reports/g4-review.yaml`（`schemas/g4-review.schema.json`，範例 `docs/templates/g4-review.example.yaml`），由人複製為 `reviews/g4/<commit>.yaml` 提交（`reviews/` 受 CODEOWNERS 審核；harness 不得自行寫入）。G4 job 以 `scripts/g4_review.py gate` 讀取對 PR head **有效**的紀錄——依計入呼叫紀錄的受審範圍聯集判斷（#361，不再要求 `commit` 是 head 的祖先）：(1) 受審範圍內每個路徑在 head 的 git blob ID 皆與呼叫紀錄相同（刪除也算變更）；(2) PR 變更的檔案（`base...head`，`reviews/g4/` 與 `rulings/` 除外）都在受審範圍聯集內（`gate` 沒有 `--base` 不得把涵蓋當成通過；本機 `check` 沒有 `--base` 只查第 1 條並註明未檢查涵蓋）——並推導狀態：

| 情況 | G4 狀態 |
|---|---|
| 靜態 blocking，或 LLM 發現屬 blocking 且經人工裁決（`rulings/`）confirm | `fail` |
| 無紀錄、紀錄過期、實際執行的 family < `min_families_for_high_risk`、必要角色缺席、`recorded_by.handle` 空白（紀錄未經人確認；信任上限也會因此降級，但 `incomplete` 優先）、coverage 有 pending／untested | `incomplete` |
| 任一發現 `requires_human` 且無有效裁決；blocking 發現尚無人工裁決（即使模型一致 confirm，也不能自行 pass 或 fail）；紀錄未獲信任（見下方「信任上限」） | `pending` |
| 其餘 | `pass` |

多種情況同時成立時取最嚴者，順序見 docs/10 §9.1（`scripts/gate_verdict.py` 的 `verdict`）；G4 的推導在 `scripts/g4_review.py` 的 `derive_gate`。

這張表是 `derive_gate` 組裝當下的閘門狀態（G4 的 PR 留言顯示的就是它）。消費前還有最終判定（`gate_verdict.finalize`，docs/10 §9.1）：coverage 仍為 `pending`（待併入）的控制視同未實測。紀錄未獲信任時，`derive_gate` 會同時把 `VS-G4-LLM-REVIEW` 的 coverage 降為 `pending`，所以阻擋判定與 `summary.md` 看到的 G4 是 **`incomplete`**，不是 `pending`（#518；`g4_review.py` 的 selftest 核對）。無紀錄時同樣以 `pending`（待併入）記這個控制，閘門本來就是 `incomplete`。

紀錄本身受規則約束（`g4_review.py check`，違規即 CI 失敗）：provider 名稱與 family 必須與 `config/providers.yaml` 一致；意見只能來自實際執行（`state: ran`）的 provider；分歧、少數意見、高風險發現 family 不足 → `requires_human` 必須為 true；沒有 `ruling_ref` 時 `validation_status` 只能是 `pending`、`evidence_grade` 最高 E2。也就是說，紀錄只能「誠實陳述審查發生了什麼」，不能自行宣告結論；結論只來自裁決。

**信任上限（職責分離）**：紀錄由本 PR 新增或修改時不能自證。只有在「非 PR 作者在目前 head SHA 上 approve（之後再 push 需重新 approve）」且「`recorded_by.handle` 不是 PR 作者、而且就是其中一位核准者」時（確認紀錄的人必須親自 approve，不能只填別人的帳號），紀錄才能把 G4 推到 `pass`；否則 `pass` 降為 `pending`，`VS-G4-LLM-REVIEW` 的 coverage 降為待併入，最終判定為 `incomplete`（見上方狀態表下的說明；`fail` 不受影響）。`recorded_by.handle` 空白（harness 產出時的預設）一律不採信。已在 base 分支上的紀錄經過另一個 PR 審查合併，照常採用。approve 由 G4 job 以 GitHub API 取得，只採計同時符合下列條件者（#547、#604）：author_association 為 OWNER／MEMBER／COLLABORATOR、帳號類型是 `User`（排除 Bot）、以權限 API（`getCollaboratorPermissionLevel`）查得 `write` 以上（`admin`／`write`；`maintain` 回報為 `write`）。COLLABORATOR 包含只有 read／triage 權限的協作者，公開 repo 上任何帳號也都能送出 approve，所以不能只看 author_association。清單或權限查詢失敗視為沒有 approve（fail closed）；`ci_invariants.approval_permission_wiring` 檢查讀 review 的步驟都有權限查詢。判定腳本 `scripts/g4_review.py`、政策與 mode 在 CI 中取自 default branch（main，不是 PR 的 base：base 由 PR 作者決定），PR head 只當資料讀取，PR 不能改寫決定自己結果的邏輯；pr-gates 只由 `pull_request` 觸發、不提供手動觸發（#547：手動觸發沒有 base，產生的同名 check 會掛在同一個 head SHA 上，蓋掉 PR 那次的結果；`ci_invariants.pr_gates_triggers` 擋下加回其他觸發），approve／dismiss 後的重判則由獨立的 `.github/workflows/g4-review-rerun.yml`（監聽 `pull_request_review` 的 `submitted`／`dismissed`，#363）以受信任樹重跑 G4 靜態與 `g4_review.py gate` 並更新 PR 留言，不必重跑整套 G1–G3。萬一沒有 base 可比對，紀錄一律不採信；workflow 檔本身仍取自 PR head，由 CODEOWNERS 與 branch protection 把關。G4 不在 `config/policy/blocking-policy.yaml` 的 `incomplete_gate_is_blocking_in_enforce`，所以 enforce 模式下 G4 `incomplete`／`pending` 不擋 merge（有 blocking 發現，包括待裁決的，照樣擋）；若要改為阻擋，須由人類在獨立 PR 修改該政策（AGENTS.md 規則 1）。不加進清單是 [#215](https://github.com/chinchiang/MultiAgentDelta/issues/215) 的決定：單人維護時，紀錄無法由非作者在 PR head 上確認，G4 必然停在 `incomplete` 或 `pending`，加進清單會讓 enforce 下所有 PR 都無法合併。有第二位具 COLLABORATOR 以上身分的審查者，或決定讓 G4 LLM 審查成為合併條件時，應重新評估；`mode: enforce` 時 `scripts/validate.py` 會印出提醒（WARN，不擋）。

外部專案的紀錄（`reviews/g4/external/<commit>.yaml`）適用同一條規則，由 `.github/workflows/review-record-trust.yml` 的「外部 G4 紀錄不得自證」check 檢查（`scripts/g4_review.py external-trust`）。這個 check 也會在 review 送出或撤銷時重新判定。

## 對應控制（ASVS、CWE、LLM Top 10、MAESTRO）

| 類型 | ID |
|---|---|
| ASVS 5.0（節層級，自編；V7–V10、V16 為 vibesec-extension） | `ASVS5-V7.1` Session、`ASVS5-V8.1` 授權文件化、`ASVS5-V8.2` 物件層級授權、`ASVS5-V8.3` 操作層級 / 縱深、`ASVS5-V2.3` 多人審批（HITL）、`ASVS5-V10.1` OAuth 受眾、`ASVS5-V16.1` 稽核日誌 |
| vibesec | `VS-G4-AGENT-TOOL-ALLOWLIST`、`VS-G4-RULES-FILE-UNICODE`、`VS-G4-MCP-RESOURCE-INDICATOR`、`VS-G0-LETHAL-TRIFECTA` |
| CWE | `CWE-639`、`CWE-284`、`CWE-287`、`CWE-863`、`CWE-250`、`CWE-94` |
| LLM Top 10 2025 | `LLM06:2025` Excessive Agency、`LLM01:2025` Prompt Injection（Rules File）、`LLM08:2025` Vector / Embedding（向量庫租戶隔離） |
| MAESTRO | `MAESTRO-L2`（RLS）、`MAESTRO-L3`（工具、MCP）、`MAESTRO-L6`（前端假象、單層授權）、`MAESTRO-L7`（Rules File） |

## 驗證方式

1. **靜態 fixture**：`db.query(Todo).filter(Todo.id == id)` 在路由內 → advisory；加 `Todo.owner_id == user.id` → 無。`alter table … disable row level security` → advisory（L3 為 blocking）。`@tool def execute_sql` → advisory（L3 為 blocking）。`.cursorrules` 含 U+200B → advisory。
2. **審查流程**：抽樣 PR 檢查 `finding.review.opinions[]`：≥ 2 家族、round 1 無互引、分歧有 `requires_human: true`，裁決後有 `human_decision` 與 `review.ruling_ref`（指向 `rulings/<id>.yaml`，每則少數意見都有回應；格式見 docs/09 §12）。
3. **白箱 → 黑箱**：每個 G4 advisory 的 BOLA 候選都在 G5 `config/target-profiles.yaml` 的 `bola_idor` 有對應 resource；G5 結果回填 `validation_status`。
4. **OPA 單元測試（尚未提供：repo 內沒有 `.rego`，屬規劃項目）**：`opa test config/policy/` 含「general_assistant 呼叫 execute_sql → deny」「ops_agent restart_service 無 approval → deny、有 approval → allow」。
5. **MCP**：以缺 `resource` 參數的授權請求測試 MCP server → 必須拒絕（401 / invalid_target）。
6. **人工簽核**：AI 生成模組上線前，identity-authz 與 architecture 各一位人員在 g4 報告簽名；少數意見保留於 `risk_register.json`。
