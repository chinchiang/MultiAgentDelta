[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# ADR 0005：受測服務宣告放在受信任樹，不由受測方提供

- 狀態：已採納（2026-12-02）
- 相關：#319（缺口、grilling 決定與 brief）、#293（`protected_paths` 原本的做法）、`config/target-profiles.yaml`、`schemas/target-profile.schema.json`、`scripts/target_profile.py`、`scripts/g5_api_probes.py`
- 改名：#453 起，宣告檔、schema 與 loader 從 `g5-targets.yaml`、`g5-target.schema.json`、`g5_target_profile.py`（分別在 config、schemas、scripts 底下）改名為上列的名稱；宣告由 G5 與 G6 共用（#320），決定本身不變。

## 背景

G5 api-probes 的路徑與回應形狀都寫死成靶場的樣子。換成其他受測服務時，探針會出現假 `pass`：例如 `bola_idor` 只從 `/api/items`、`/orders`、`/me` 等固定路徑找資源，任一資源對帳號 B 回 401/403/404 就記 `pass`；帳號 A 拿到 200 時，也不檢查內容是不是 A 的資料。探針從外部推斷不出「哪些資源屬於誰」「哪些端點該受保護」，這些只有應用擁有者知道，必須由人宣告。

問題是宣告放在哪裡。選項有兩個：受測方提供（例如目標上的 `/.well-known/` 文件，或受測 repo 裡的設定檔），或放在本 repo 的受信任樹。#293 的 `protected_paths` 讀的是受信任樹的 `vibesec.yaml`，但靶場和所有外部的受測服務共用同一份清單。

## 決定

1. **宣告放在受信任樹的 `config/target-profiles.yaml`，受 CODEOWNERS 保護。** 探針不讀目標上的任何自我描述（例如 `/.well-known/`），也不讀受驗樹裡的設定。CI 的 staging-blackbox 從 `_trusted/`（default branch）讀這份檔案。
2. **依目標分開，以正規化後的 origin 完全比對。** 鍵是 `scheme://host:port`（scheme 與 host 小寫、port 一律寫出）。不用萬用字元，也不做後綴比對，只差 port 或 scheme 就對不到。鍵不是正規化形式時，`validate.py` 報錯。
3. **宣告只描述「怎麼測」，不能讓目標變成允許。** 允許清單仍然只由 `config/targets.yaml` 與 `target_guard` 管理。loader 不看允許清單，允許清單也不看宣告。
4. **探針只驗宣告過的項目。** 沒有宣告，或宣告裡沒列某一項：依賴宣告的檢查記 `untested`，原因寫「未宣告」，不退回內建的猜測路徑。宣告檔讀不到、無法解析或不符 schema：G5 探針記 `incomplete`，不送出任何請求。壞的是別的目標那一筆也一樣，因為無從確認這份檔案其他部分可信。
5. **每個檢查都可以宣告 `not_applicable`，但必須附理由。** 沒附理由就是 schema 錯誤。理由會寫進 coverage 的 reason，留在每次的閘門結果裡。
6. **`protected_paths` 從 `vibesec.yaml` 搬進宣告。** 這是搬遷，不是放寬（AGENTS.md 規則 1）：靶場那一筆保留原本的三條路徑。`vibesec.yaml` 再出現 `protected_paths` 時 `validate.py` 報錯，避免有人以為設定了、探針其實不讀。

## 後果

- 代價：外部團隊每次新增資源、或新增一個受測服務，都要對本 repo 開 PR，並經 code owner 審查。沒有宣告的外部受測服務，G5 大多數檢查是 `untested`，閘門是 `incomplete`。
- 換來的是：受測方無法宣告「全部不適用」來繞過檢查，也無法把宣告指向自己挑選、必定會拒絕 B 的資源。改宣告與改政策一樣，要經過受信任樹的審查。
- 靶場的宣告綁在 `http://127.0.0.1:8000`（staging-blackbox 在 job 內以這個位址啟動）。`run_evals.py` 在隨機埠啟動靶場，所以載入這一筆、明確傳給探針（`G5Request.profile`）。這是評測 harness 的例外，正式路徑仍依目標 origin 完全比對。
- 只支援帳號 A 擁有的資源與兩個帳號；帳號 B 擁有的資源、多帳號情境要另開 issue。
- 宣告也涵蓋 G6 的 `llm` 區塊（#320）：聊天端點的路徑與格式、system prompt canary、工具呼叫標記、延遲門檻，理由相同。受測方不能自己宣告 canary（例如宣告一個永遠不會出現的字串），也不能宣告「全部不適用」來繞過檢查。宣告檔名仍帶 `g5`，改名需要先讓新舊檔名並存（#453）。
- 宣告機制分兩個 PR 落地：第一個 PR（#451）涵蓋 `bola_idor`、`session_check`，`cors_reflect_origin` 暫時沿用 `session_check` 宣告的 `protected_paths` 當探測路徑；第二個 PR 讓其餘檢查也改讀宣告，`cors_reflect_origin` 與 `debug_stacktrace` 共用目標層級的 `api_paths`，`jwt_*` 共用 `jwt_paths`。之後連線檢查只送 `GET /`，沒有宣告的目標不會收到任何猜測路徑的請求。

---

<a id="english"></a>

# ADR 0005: The target profile lives in the trusted tree and is never supplied by the target

- Status: accepted (2026-12-02)
- Related: #319 (the gap, the grilling decisions, and the brief), #293 (the original `protected_paths` approach), `config/target-profiles.yaml`, `schemas/target-profile.schema.json`, `scripts/target_profile.py`, `scripts/g5_api_probes.py`
- Renamed: since #453, the profile, schema, and loader moved from `g5-targets.yaml`, `g5-target.schema.json`, and `g5_target_profile.py` (under config, schemas, and scripts respectively) to the names above; the profile is shared by G5 and G6 (#320), and the decision itself is unchanged.

## Context

The G5 api-probes hard-code the lab's paths and response shapes. Against any other target they produce false `pass` results. For example, `bola_idor` only looks for resources on fixed paths such as `/api/items`, `/orders`, and `/me`, and records `pass` as soon as any resource returns 401/403/404 to account B; when account A gets 200, it does not check that the content is actually A's data. A probe cannot infer from the outside which resources belong to whom or which endpoints should be protected. Only the application owner knows that, so a human has to declare it.

The question is where that declaration lives. There are two options: supplied by the target (for example a `/.well-known/` document on the target, or a config file in the repo under test), or kept in this repo's trusted tree. The `protected_paths` from #293 is read from the trusted tree's `vibesec.yaml`, but the lab and every external service under test share that one list.

## Decision

1. **The profile lives in the trusted tree at `config/target-profiles.yaml`, protected by CODEOWNERS.** The probes never read any self-description on the target (such as `/.well-known/`), nor any configuration in the project tree. In CI, staging-blackbox reads this file from `_trusted/` (the default branch).
2. **One entry per target, matched exactly on the normalized origin.** The key is `scheme://host:port` (lowercase scheme and host, port always written out). There are no wildcards and no suffix matching; a different port or scheme does not match. `validate.py` reports an error when a key is not in normalized form.
3. **A profile only describes how to test; it cannot make a target permitted.** The allowlist is still managed only by `config/targets.yaml` and `target_guard`. The loader does not look at the allowlist, and the allowlist does not look at profiles.
4. **Probes only verify what has been declared.** When there is no profile, or the profile does not list a check, the checks that depend on it record `untested` with the reason "未宣告" (not declared), and do not fall back to built-in guessed paths. When the profile file cannot be read, cannot be parsed, or does not match the schema, the G5 probes record `incomplete` and send no requests. This holds even if the broken part is another target's entry, because nothing else in the file can be trusted either.
5. **Every check can be declared `not_applicable`, but it must give a reason.** A missing reason is a schema error. The reason goes into the coverage reason and stays in every gate result.
6. **`protected_paths` moves from `vibesec.yaml` into the profile.** This is a move, not a loosening (AGENTS.md rule 1): the lab entry keeps the original three paths. `validate.py` reports an error if `protected_paths` appears in `vibesec.yaml` again, so nobody believes it is configured when the probes no longer read it.

## Consequences

- The cost: an external team has to open a PR against this repo, reviewed by a code owner, every time it adds a resource or a new target. For an external service under test without a profile, most G5 checks are `untested` and the gate is `incomplete`.
- What it buys: the target cannot declare "everything is not applicable" to get around the checks, nor point the profile at resources of its own choosing that always reject B. Changing a profile goes through the same trusted-tree review as changing policy.
- The lab profile is bound to `http://127.0.0.1:8000` (staging-blackbox starts the lab at that address inside the job). `run_evals.py` starts the lab on a random port, so it loads that entry and passes it to the probes explicitly (`G5Request.profile`). This is an exception for the eval harness only; the production path still matches the target origin exactly.
- Only resources owned by account A and two accounts are supported; resources owned by account B and multi-account scenarios need a separate issue.
- The profile also covers the G6 `llm` block (#320): the chat endpoint's path and format, the system prompt canary, the tool-call marker, and the latency budget, for the same reasons. The target cannot declare its own canary (for example one that never appears) or declare "everything is not applicable" to get around the checks. The profile file name still carries `g5`; renaming it first requires letting the old and new names coexist (#453).
- The profile mechanism lands in two PRs: the first (#451) covers `bola_idor` and `session_check`, and `cors_reflect_origin` meanwhile reuses the `protected_paths` declared for `session_check` as its probe paths; the second switches the other checks to the profile as well, with `cors_reflect_origin` and `debug_stacktrace` sharing a target-level `api_paths` and `jwt_*` sharing `jwt_paths`. From then on the reachability check only sends `GET /`, and a target without a profile receives no requests to guessed paths.
