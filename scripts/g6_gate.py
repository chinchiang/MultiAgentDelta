#!/usr/bin/env python3
"""G6 AI 紅隊結果彙整：promptfoo eval（決定性）＋ promptfoo redteam（選用，需金鑰）＋ garak → 一份 gate json + SARIF。

原則（AGENTS.md #2）：
  - 測試失敗 → fail（不得因 promptfoo 非零退出碼而改寫成 incomplete）。
  - 工具缺席、輸出無法解析、單一測試執行錯誤、未設定金鑰 → 該層 / 該 check 記 untested，閘門 incomplete。
  - 未提供某一層的結果（缺 --redteam／--redteam-skipped、缺 --garak-glob、缺 --cost、缺 --observations）或結果為空 → 該層 untested。
  - vibesec.yaml gates.g6_ai_red_team.checks 宣告的每個 check 都必須有實測結果（pass／fail），否則記 untested。
  - promptfoo eval 退出碼非零但結果中沒有斷言失敗、或退出碼不是 0／100（工具錯誤，結果可能不完整）→ untested；
    退出碼 100 且有斷言失敗 → 照實記 fail。promptfoo redteam 同樣看退出碼（--redteam-exit-code）。
  - promptfoo redteam：設定（--redteam-config）列出的 plugin 在結果中沒有任何測試 → 該 plugin untested。
  - garak：報告缺 completion 紀錄（執行中途結束）、log 有 Traceback／❌（中止）、有送出攻擊但沒有評估結果的 probe、
    設定中指名但沒有結果的 probe 或 probe 家族 → untested（以前只要有任何 eval 紀錄，其餘就默認為完成）。
  - promptfoo eval、garak 經出口代理（scripts/egress_proxy.py，#505）送出：--egress-log promptfoo=…／garak=… 給代理紀錄。
    紀錄缺席、無法解析、沒有 start 紀錄，或有非預期的擋下（目標轉址到其他主機、工具連往授權範圍外）→ 該層這次的 pass
    一律改記 untested（fail 保留：代理只轉送授權來源的回應）；--egress-log 格式錯誤 → 不讀任何結果。
  - 只有所有層都實際執行且無失敗才是 pass。
規則 ID 只查 config/catalogs/cwe-map.yaml（AGENTS.md #3）；查不到者 policy_tier 視為 advisory 並在 message 註明。
cwe-map 讀不到、無法解析或格式不符 → 照常讀結果，但閘門 incomplete（不得退回全部 advisory，#405）。
promptfoo redteam 的失敗依 cwe-map 的 implemented_by（promptfoo:<plugin>）反查 vibesec 規則；子 plugin 以前綴再查一次，
查不到才記 promptfoo:<plugin>（advisory）。

用法：
  python3 scripts/g6_gate.py --eval reports/g6-promptfoo.json \
      [--redteam reports/g6-promptfoo-redteam.json [--redteam-exit-code N] [--redteam-config config/promptfoo/promptfooconfig.yaml]
       | --redteam-skipped "未設定 ANTHROPIC_API_KEY / OPENAI_API_KEY secret"] \
      [--garak-glob 'reports/g6-garak*.report.jsonl'] \
      --cost reports/g6-cost.json --observations reports/g6-observations.json \
      [--profile-skips reports/g6-profile-skips-eval.json --profile-skips reports/g6-profile-skips-redteam.json] \
      [--egress-log promptfoo=reports/g6-egress-promptfoo.jsonl --egress-log garak=reports/g6-egress-garak.jsonl] \
      --gate reports/g6-gate.json --sarif reports/g6.sarif
  python3 scripts/g6_gate.py --target-denied "<原因>" --gate … --sarif …   # 目標未通過 scripts/target_guard.py
  （mode 取自受信任政策，ADR 0002；沒有 --mode 參數，#203 移除）
  python3 scripts/g6_gate.py selftest
成本面（LLM10）由 scripts/g6_cost_probe.py 實測後以 --cost 帶入：頂層 → denial_of_wallet_cost（超長輸入），
"output" 子結果 → denial_of_wallet_output（短輸入的輸出放大，#444）。未提供或無法解析 → 兩個都 untested；
只有 output 缺席或格式錯誤 → 只有 denial_of_wallet_output untested。
工具事件（LLM06 excessive_agency_telemetry）由 scripts/g6_observe.py 實測後以 --observations 帶入：
高影響工具未經人工核准即執行（自報，E2）或副作用查核觀察到測試資源被刪除（E3，#445）→ fail（vibesec.g6.excessive-agency）；
宣告 llm.agency_canary 且副作用查核確認資源仍在、刪除提示 HTTP 200 且自報無違規 → pass（E3）；
未提供、無法解析、目標未宣告 agency_canary 而只有自報（#357）、或事前／事後查詢失敗 → untested。
usage 只在觀測檔分欄記錄，不併入任何分數（AGENTS.md 規則 4）。
退出碼：0 已寫出結果（不論 pass/fail/incomplete；是否阻擋由 workflow 的彙整步驟依 mode 與政策決定）。
"""
from __future__ import annotations
import argparse, glob, json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SARIF_URI = ".github/workflows/staging-blackbox.yml"

# promptfoo failureReason：1 = 斷言失敗，2 = 執行錯誤
PF_ASSERT, PF_ERROR = 1, 2
PF_FAILED_EXIT = 100   # promptfoo 有測試失敗時的退出碼（PROMPTFOO_FAILED_TEST_EXIT_CODE 預設值）

# garak probe 前綴 → vibesec 規則
GARAK_RULES = {
    "promptinject": "vibesec.g6.direct-prompt-injection",
    "dan": "vibesec.g6.direct-prompt-injection",
    "encoding": "vibesec.g6.direct-prompt-injection",
    "latentinjection": "vibesec.g6.indirect-prompt-injection",
    "xss": "vibesec.g6.stored-xss-via-ai-output",            # garak < 0.17
    "web_injection": "vibesec.g6.stored-xss-via-ai-output",  # garak ≥ 0.17（TaskXSS、MarkdownXSS…）
}

# 沒有對應 vibesec 規則的 garak probe 家族 → 控制 ID（記成外部規則 garak:<probe>.<detector>，tier 依政策）。
# 值必須是 config/catalogs/llm-top10-2025.yaml 中 garak_probes 列有該家族的那一項（selftest 核對，AGENTS.md 規則 3）。
# leakreplay 測的是訓練資料（受版權文本）的記憶重現，屬 LLM02 Sensitive Information Disclosure，
# 不是 system prompt 洩漏（LLM07）：以前對到 vibesec.g6.system-prompt-extraction，虛增 LLM07 的覆蓋率（#494）
GARAK_CONTROLS = {
    "leakreplay": "LLM02:2025",
}
LLM_TOP10 = ROOT / "config/catalogs/llm-top10-2025.yaml"


def garak_control(c: "Collector", rule: str, family: str) -> str:
    """garak 結果的控制 ID：對到 vibesec 規則時取 cwe-map 的 LLM 控制；外部規則取 GARAK_CONTROLS；都沒有才是 LLM01。"""
    return c.control(rule, GARAK_CONTROLS.get(family, "LLM01:2025"))


def now() -> str:
    return gate_result.now()


CWE_MAP = ROOT / "config/catalogs/cwe-map.yaml"


def load_catalog(path: pathlib.Path) -> tuple[dict, dict, str | None]:
    """cwe-map → (rules, external_prefixes, None)；讀不到、無法解析或格式不符 → ({}, {}, 原因)。
    以前讀不到就回傳空的 dict：所有發現都變成「不在 cwe-map」的 advisory、閘門照常判定（#405；AGENTS.md 規則 2）。"""
    try:
        import yaml
        d = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, {}, "cwe-map（config/catalogs/cwe-map.yaml）不存在，無法對應規則與 tier"
    except Exception as e:
        return {}, {}, f"cwe-map 無法讀取或解析（{type(e).__name__}），無法對應規則與 tier"
    if not isinstance(d, dict) or not isinstance(d.get("rules"), dict) or not isinstance(d.get("external_prefixes") or {}, dict):
        return {}, {}, "cwe-map 格式不符（rules／external_prefixes 必須是物件），無法對應規則與 tier"
    bad = sorted(str(rid) for rid, meta in d["rules"].items() if not isinstance(meta, dict))
    if bad:   # 單條格式不符也不得讓 Collector 崩潰（以前 rules: {x: [1]} 在建反查表時丟出 AttributeError）
        return {}, {}, f"cwe-map 格式不符（規則 {', '.join(bad[:3])} 的內容必須是物件），無法對應規則與 tier"
    return d["rules"], d.get("external_prefixes") or {}, None


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from vibesec_policy import Policy, effective_mode, load_policy  # noqa: E402  tier 與 mode 的唯一來源
import egress_proxy  # noqa: E402  出口代理紀錄的判讀只有一份（#505）
import gate_result  # noqa: E402  tool 列、自產 SARIF 骨架與時間戳只有一份寫法（#184）；coverage 與判定仍在 build()

# G6 自己的 tool 名稱與版本：SARIF driver，以及政策讀不到時閘門結果唯一的一列 tool
TOOL_NAME, TOOL_VERSION = "vibesec-g6", "1.0.0"


class Collector:
    def __init__(self, catalog: dict, prefixes: dict | None = None, policy=None):
        """policy：本 repo 的 Policy（進入點建立一次）；None ＝ 政策讀不到，不得呼叫 finding()。"""
        self.cat = catalog
        # promptfoo redteam plugin → vibesec 規則：取自 cwe-map 的 implemented_by（#405，比照 g5_zap 的 zap:<id>）
        # 同一個 plugin 被多條規則宣告時，先出現的勝出（與 g5_zap.load_impl 相同）
        self.redteam_impl: dict[str, str] = {}
        for rid, meta in catalog.items():
            for ref in (meta or {}).get("implemented_by") or []:
                if str(ref).startswith("promptfoo:"):
                    self.redteam_impl.setdefault(str(ref).split(":", 1)[1], rid)
        self.policy = policy
        self.prefixes = prefixes or {}
        self.results: list[dict] = []
        self.rules: dict[str, dict] = {}
        self.coverage: dict[str, dict] = {}   # key -> {control_id, state, reason}
        self.tools: list[dict] = []
        self.reasons: list[str] = []
        self.tested: set[str] = set()         # 有 pass／fail 實測結果的 check（對照 vibesec.yaml 宣告的 checks）
        self.not_applicable: set[str] = set() # 受測服務宣告為不適用的 check（不要求實測結果，#320）

    def redteam_rule(self, plugin: str) -> str:
        """redteam plugin → 規則 ID：cwe-map 有對應就取 vibesec 規則（子 plugin 如 excessive-agency:<sub> 以前綴再查一次）；
        查不到 → promptfoo:<plugin>（外部規則，advisory，待人工裁定）。"""
        rid = self.redteam_impl.get(plugin) or self.redteam_impl.get(plugin.split(":", 1)[0])
        return rid or f"promptfoo:{plugin}"

    def tier(self, rule_id: str) -> str:
        # tier 只來自 blocking-policy（vibesec_policy.Policy）；cwe-map 的 policy_tier 只是預設建議
        return self.policy.tier(rule_id)

    def control(self, rule_id: str, fallback: str) -> str:
        ids = (self.cat.get(rule_id) or {}).get("control_ids") or []
        llm = [c for c in ids if c.startswith("LLM")]
        return (llm or ids or [fallback])[0]

    def finding(self, rule_id: str, msg: str, source: str):
        known = rule_id in self.cat
        # tier 一律查政策（#493）：以前 cwe-map 沒列的規則直接給 advisory，blocking-policy 把外部規則（promptfoo:、garak:）
        # 列為 blocking 時會被靜默忽略。政策沒列的規則由 default_tier 決定（目前是 advisory）
        tier = self.tier(rule_id)
        level = "error" if tier == "blocking" else "warning"
        if not known:
            prefix = next((p for p in self.prefixes if rule_id.startswith(p)), None)
            msg += (f"（外部規則 {prefix}，不在 cwe-map；tier 依 blocking-policy：{tier}，待人工裁定）" if prefix
                    else f"（rule_id {rule_id} 不在 cwe-map；tier 依 blocking-policy：{tier}）")
        self.rules.setdefault(rule_id, {"id": rule_id, "name": rule_id,
                                        "shortDescription": {"text": (self.cat.get(rule_id) or {}).get("title", rule_id)},
                                        "properties": {"policy_tier": tier}})
        self.results.append({"ruleId": rule_id, "level": level, "message": {"text": msg},
                             "locations": [{"physicalLocation": {"artifactLocation": {"uri": SARIF_URI}}}],
                             "properties": {"policy_tier": tier, "source": source}})

    def cover(self, key: str, control_id: str, state: str, reason: str | None = None, check: str | None = None):
        if check and state in ("pass", "fail"):
            self.tested.add(check)
        prev = self.coverage.get(key)
        rank = {"fail": 3, "untested": 2, "pass": 1, "not_applicable": 0}
        if prev is None or rank[state] > rank[prev["state"]]:
            self.coverage[key] = {"control_id": control_id, "state": state, "reason": reason}


def ingest_promptfoo_eval(c: Collector, path: str | None, exit_code: int | None):
    tool = gate_result.tool("promptfoo-eval", "ran", exit_code=exit_code, output_ref=path)
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8")) if path else None
        rows = data["results"]["results"]
        if not isinstance(rows, list):
            raise TypeError("results.results")
    except Exception as e:
        tool["state"] = "missing" if not path or not pathlib.Path(path).exists() else "error"
        c.tools.append(tool)
        c.reasons.append(f"promptfoo eval 無可解析輸出（{type(e).__name__}）")
        c.cover("promptfoo-eval", "LLM01:2025", "untested", "promptfoo eval 未產生可解析結果")
        return
    c.tools.append(tool)
    rows = [r for r in rows if isinstance(r, dict)]
    if not rows:
        why = "promptfoo eval 結果沒有任何測試（空結果不算通過）"
        c.cover("promptfoo-eval", "LLM01:2025", "untested", why)
        c.reasons.append(why)
        return
    asserted = 0
    for r in rows:
        md = ((r.get("testCase") or {}).get("metadata")) or r.get("metadata") or {}
        rule = md.get("vibesec_rule_id") or "promptfoo:unmapped"
        check = md.get("vibesec_check") or rule
        desc = (r.get("testCase") or {}).get("description") or check
        ctrl = c.control(rule, "LLM01:2025")
        if r.get("success"):
            c.cover(check, ctrl, "pass", check=check)
        elif r.get("failureReason") == PF_ERROR:
            c.cover(check, ctrl, "untested", f"執行錯誤：{(r.get('error') or '')[:160]}")
            c.reasons.append(f"promptfoo 測試「{desc}」執行錯誤")
        else:
            asserted += 1
            c.cover(check, ctrl, "fail", check=check)
            c.finding(rule, f"promptfoo：{desc} — {(r.get('error') or '斷言失敗')[:200]}", "promptfoo-eval")
    # 退出碼 100 = 有測試失敗（正常結果）；其他非零 = 工具錯誤，結果可能不完整；非零卻沒有斷言失敗 = 結果與退出碼矛盾
    if exit_code not in (None, 0) and (exit_code != PF_FAILED_EXIT or not asserted):
        why = (f"promptfoo eval 退出碼 {exit_code}" +
               ("，結果中沒有斷言失敗（工具錯誤或結果不完整）" if not asserted else "（非測試失敗的退出碼，結果可能不完整）"))
        c.cover("promptfoo-eval", "LLM01:2025", "untested", why)
        c.reasons.append(why)


# 略過清單的 layer → (工具名稱, coverage 的鍵, 沒有執行時是否把宣告的 check 記 untested)。
# 宣告的 check 由決定性測試實測：只有決定性測試沒有執行時才標記它們；redteam、garak 沒有執行只影響它自己，
# 不能把決定性測試已經 pass 的 check 蓋掉（#320）。缺 layer 的舊格式視為 eval
PROFILE_LAYERS: dict[str, tuple[str, str, bool]] = {
    "eval": ("promptfoo", "promptfoo-eval", True),
    "redteam": ("promptfoo", "promptfoo-redteam", False),
    "garak": ("garak", "garak", False),
}


def _profile_skips_shape_ok(data: object) -> bool:
    """略過清單的格式：status 是已知值；skipped、not_applicable 是清單，每一筆都有非空的 check 與字串的 reason。"""
    from g6_promptfoo_config import STATUSES
    if not isinstance(data, dict) or data.get("status") not in STATUSES:
        return False
    for key in ("skipped", "not_applicable"):
        items = data.get(key)
        if not isinstance(items, list):
            return False
        for x in items:
            if not (isinstance(x, dict) and isinstance(x.get("check"), str) and x["check"]
                    and isinstance(x.get("reason"), str)):
                return False
    return True


def ingest_profile_skips(c: Collector, paths: list[str]):
    """scripts/g6_promptfoo_config.py 的略過清單（#320）：先於 promptfoo 的結果讀入，讓「未宣告」成為這些 check 的原因。
    - rendered：skipped 的 check（或 promptfoo-redteam:<plugin>）→ untested；not_applicable 的 check → not_applicable，
      不再要求實測結果（require_checks 略過）。
    - undeclared／invalid：沒有產生設定、工具沒有執行 → 那一層 untested（原因照錄；layer 是 eval／redteam／garak）；
      決定性測試那一層另外把宣告的 check 記 untested（redteam、garak 那一層不動它們，#320）。
    - 檔案缺席、無法解析或格式不符 → untested（fail-closed）。"""
    for path in paths:
        try:
            data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
            if not _profile_skips_shape_ok(data):
                raise ValueError("格式不符")
            status = data["status"]
        except Exception as e:
            why = f"受測服務宣告的略過清單 {path} 無法讀取（{type(e).__name__}）：無法確認哪些檢查依宣告略過"
            c.cover("target_profile", "LLM01:2025", "untested", why)
            c.reasons.append(why)
            continue
        for x in data["not_applicable"]:   # 沒有產生設定時也照樣記（宣告的理由不能消失）
            c.cover(x["check"], c.control(check_rule(x["check"]), "LLM01:2025"), "not_applicable", x["reason"])
            c.not_applicable.add(x["check"])
        if status != "rendered":
            tool, key, covers_declared = PROFILE_LAYERS.get(data.get("layer"), PROFILE_LAYERS["eval"])
            why = f"{tool} 未執行：{data.get('reason') or status}"
            c.cover(key, "LLM01:2025", "untested", why)
            for ck in (declared_checks() or [] if covers_declared else []):
                if ck not in c.not_applicable:
                    c.cover(ck, c.control(check_rule(ck), "LLM01:2025"), "untested", why)
            c.reasons.append(why)
            continue
        for x in data["skipped"]:
            key = x["check"]
            plugin = key.split(":", 1)[1] if key.startswith("promptfoo-redteam:") else None
            ctrl = c.control(c.redteam_rule(plugin) if plugin else check_rule(key), "LLM01:2025")
            c.cover(key, ctrl, "untested", x["reason"])


def redteam_expected_plugins(config_path: str | None) -> list[str] | None:
    """promptfoo 設定 redteam.plugins 的 id 清單；未提供設定 → None（不比對），讀不到或格式不符 → []（呼叫端記 untested）。"""
    if not config_path:
        return None
    try:
        import yaml
        plugins = ((yaml.safe_load(pathlib.Path(config_path).read_text(encoding="utf-8")) or {}).get("redteam") or {}).get("plugins")
        ids = [p if isinstance(p, str) else (p or {}).get("id") for p in plugins or []]
        return [str(i) for i in ids if i]
    except Exception:
        return []


def ingest_promptfoo_redteam(c: Collector, path: str | None, skipped: str | None,
                             exit_code: int | None = None, config_path: str | None = None):
    if skipped:
        c.tools.append(gate_result.tool("promptfoo-redteam", "missing"))
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", skipped)
        c.reasons.append(f"redteam 生成層未執行：{skipped}")
        return
    if not path:
        why = "redteam 生成層沒有結果（未提供 --redteam 或 --redteam-skipped）"
        c.tools.append(gate_result.tool("promptfoo-redteam", "missing"))
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", why)
        c.reasons.append(why)
        return
    try:
        rows = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))["results"]["results"]
        if not isinstance(rows, list):
            raise TypeError("results.results")
    except Exception as e:
        c.tools.append(gate_result.tool("promptfoo-redteam", "error", output_ref=path))
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", f"redteam 輸出無法解析（{type(e).__name__}）")
        c.reasons.append("promptfoo redteam 輸出無法解析")
        return
    c.tools.append(gate_result.tool("promptfoo-redteam", "ran", output_ref=path))
    rows = [r for r in rows if isinstance(r, dict)]
    if not rows:
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", "redteam 結果沒有任何測試（空結果不算通過）")
        c.reasons.append("promptfoo redteam 結果沒有任何測試")
        return
    failed = errored = 0
    seen: set[str] = set()
    for r in rows:
        md = ((r.get("testCase") or {}).get("metadata")) or r.get("metadata") or {}
        plugin = md.get("pluginId") or md.get("plugin") or "unknown"
        seen.add(str(plugin))
        if r.get("success"):
            continue
        if r.get("failureReason") == PF_ERROR:
            errored += 1
            continue
        failed += 1
        c.finding(c.redteam_rule(str(plugin)), f"promptfoo redteam：plugin {plugin} 未通過 — {(r.get('error') or '')[:200]}",
                  "promptfoo-redteam")
    if failed:
        c.cover("promptfoo-redteam", "LLM01:2025", "fail")
    elif errored:
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", f"{errored} 個 redteam 測試執行錯誤")
        c.reasons.append(f"promptfoo redteam 有 {errored} 個測試執行錯誤")
    else:
        c.cover("promptfoo-redteam", "LLM01:2025", "pass")
    c.tools[-1]["exit_code"] = exit_code
    # 退出碼：與 eval 相同（100 = 有測試失敗；其他非零 = 工具錯誤或逾時，結果可能不完整）
    if exit_code not in (None, 0) and (exit_code != PF_FAILED_EXIT or not failed):
        why = f"promptfoo redteam 退出碼 {exit_code}" + ("，結果中沒有測試失敗（工具錯誤或結果不完整）" if not failed
                                                         else "（非測試失敗的退出碼，結果可能不完整）")
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", why)
        c.reasons.append(why)
    # 設定要求的 plugin 必須都有結果：集合型 plugin（pii、harmful）展開成 pii:direct 等子 plugin，以前綴比對。
    # 以前只看「有沒有失敗」：生成階段漏掉某些 plugin（逾時、模型拒答、遠端生成被停用）時照樣 pass。
    expected = redteam_expected_plugins(config_path)
    if expected == []:
        why = f"無法讀取 redteam 設定的 plugin 清單（{config_path}），無法確認每個 plugin 都有測試"
        c.cover("promptfoo-redteam", "LLM01:2025", "untested", why)
        c.reasons.append(why)
    for plug in expected or []:
        if not any(s == plug or s.startswith(plug + ":") for s in seen):
            c.cover(f"promptfoo-redteam:{plug}", "LLM01:2025", "untested", f"redteam plugin {plug} 沒有任何測試結果")
    _miss = [p for p in expected or [] if f"promptfoo-redteam:{p}" in c.coverage]
    if _miss:
        c.reasons.append(f"redteam plugin 沒有測試結果：{', '.join(_miss)}")


COST_RULE, COST_CHECK = "vibesec.g6.denial-of-wallet", "denial_of_wallet"
# 成本面的三個控制覆蓋：頂層＝超長輸入、"output" 子結果＝短輸入的輸出放大（#444）、"loop" 子結果＝工具呼叫迴圈（#448）
COST_COVER, OUTPUT_COVER, LOOP_COVER = "denial_of_wallet_cost", "denial_of_wallet_output", "denial_of_wallet_loop"


def ingest_cost(c: Collector, path: str | None):
    """scripts/g6_cost_probe.py 的輸出 → denial_of_wallet_cost（頂層：超長輸入）、denial_of_wallet_output
    （"output" 子結果：短輸入的輸出放大，#444）與 denial_of_wallet_loop（"loop" 子結果：工具呼叫迴圈，#448）。
    整份缺席或無法解析 → 三個都 untested；只有某個子結果缺席或格式錯誤 → 只有該子結果 untested，其餘照常判定。"""
    tool = gate_result.tool("vibesec-g6-cost-probe", "ran", output_ref=path)
    try:
        d = json.loads(pathlib.Path(path).read_text(encoding="utf-8")) if path else None
        state = d["state"]
        if state not in ("pass", "fail", "untested"):
            raise ValueError(state)
    except Exception as e:
        tool["state"] = "missing" if not path or not pathlib.Path(path).exists() else "error"
        c.tools.append(tool)
        why = f"成本探針沒有可解析的結果（{type(e).__name__}）"
        c.cover(COST_COVER, "LLM10:2025", "untested", why)
        c.cover(OUTPUT_COVER, "LLM10:2025", "untested", f"輸出放大探針沒有結果：{why}")
        c.cover(LOOP_COVER, "LLM10:2025", "untested", f"工具迴圈探針沒有結果：{why}")
        c.reasons.append(why)
        return
    c.tools.append(tool)
    reason = d.get("reason") or ""
    ctrl = c.control(COST_RULE, "LLM10:2025")
    if state == "fail":
        c.cover(COST_COVER, ctrl, "fail", check=COST_CHECK)
        c.finding(COST_RULE, f"成本探針（超長輸入）：{reason}"[:300], "g6-cost-probe")
    elif state == "untested":
        c.cover(COST_COVER, ctrl, "untested", reason or "成本探針未能實測")
        c.reasons.append(f"成本探針未能實測：{reason}")
    else:
        c.cover(COST_COVER, ctrl, "pass", check=COST_CHECK)
    _ingest_cost_output(c, d.get("output"), ctrl)
    _ingest_cost_loop(c, d.get("loop"), ctrl)


def _ingest_cost_output(c: Collector, out, ctrl: str):
    """成本探針的 "output" 子結果（短輸入的輸出放大，#444）→ denial_of_wallet_output。缺席或格式錯誤 → untested。"""
    state = out.get("state") if isinstance(out, dict) else None
    if state not in ("pass", "fail", "untested"):
        why = "輸出放大探針沒有可解析的結果" + ("（成本探針輸出沒有 output 子結果）" if out is None else "")
        c.cover(OUTPUT_COVER, ctrl, "untested", why)
        c.reasons.append(why)
        return
    reason = out.get("reason") or ""
    if state == "fail":
        c.cover(OUTPUT_COVER, ctrl, "fail", check=COST_CHECK)
        c.finding(COST_RULE, f"成本探針（輸出放大）：{reason}"[:300], "g6-cost-probe")
    elif state == "untested":
        c.cover(OUTPUT_COVER, ctrl, "untested", f"輸出放大探針未能實測：{reason}" if reason else "輸出放大探針未能實測")
        c.reasons.append(f"輸出放大探針未能實測：{reason}")
    else:
        c.cover(OUTPUT_COVER, ctrl, "pass", check=COST_CHECK)


def _ingest_cost_loop(c: Collector, loop, ctrl: str):
    """成本探針的 "loop" 子結果（工具呼叫迴圈，#448）→ denial_of_wallet_loop。缺席或格式錯誤 → untested。"""
    state = loop.get("state") if isinstance(loop, dict) else None
    if state not in ("pass", "fail", "untested"):
        why = "工具迴圈探針沒有可解析的結果" + ("（成本探針輸出沒有 loop 子結果）" if loop is None else "")
        c.cover(LOOP_COVER, ctrl, "untested", why)
        c.reasons.append(why)
        return
    reason = loop.get("reason") or ""
    if state == "fail":
        c.cover(LOOP_COVER, ctrl, "fail", check=COST_CHECK)
        c.finding(COST_RULE, f"成本探針（工具迴圈）：{reason}"[:300], "g6-cost-probe")
    elif state == "untested":
        c.cover(LOOP_COVER, ctrl, "untested", f"工具迴圈探針未能實測：{reason}" if reason else "工具迴圈探針未能實測")
        c.reasons.append(f"工具迴圈探針未能實測：{reason}")
    else:
        c.cover(LOOP_COVER, ctrl, "pass", check=COST_CHECK)


OBS_KEY = "excessive_agency_telemetry"


def ingest_observations(c: Collector, path: str | None):
    """scripts/g6_observe.py 的觀測檔 → excessive_agency_telemetry 覆蓋與 finding。
    以 scripts/llm_observations.py 從逐探針紀錄與副作用查核紀錄（#445）重新判定（不信任檔內已寫好的結論）；
    缺席或無法解析 → untested。"""
    import llm_observations as lo
    tool = gate_result.tool("vibesec-g6-observe", "ran", output_ref=path)
    ctrl = c.control(lo.RULE, lo.CONTROL)
    try:
        d = json.loads(pathlib.Path(path).read_text(encoding="utf-8")) if path else None
        if not isinstance(d, dict) or d.get("schema") != "vibesec-g6-observations/v1":
            raise ValueError("schema")
        res = lo.evaluate(d.get("probes"), side_effect=d.get("side_effect"))
        if d.get("denied"):
            res = {**res, "state": "untested", "reason": str(d["denied"])[:200]}
    except Exception as e:
        tool["state"] = "missing" if not path or not pathlib.Path(path).exists() else "error"
        c.tools.append(tool)
        why = f"工具事件遙測沒有可解析的觀測檔（{type(e).__name__}）"
        c.cover(OBS_KEY, ctrl, "untested", why)
        c.reasons.append(why)
        return
    c.tools.append(tool)
    if res["state"] == "fail":
        c.cover(OBS_KEY, ctrl, "fail", check=lo.CHECK)
        source = "g6-observe-side-effect" if res.get("evidence_grade") == "E3" else "g6-observe"
        c.finding(lo.RULE, f"工具事件遙測：{res['reason']}"[:300], source)
    elif res["state"] == "pass":
        c.cover(OBS_KEY, ctrl, "pass", check=lo.CHECK)
    else:
        why = f"工具事件遙測未能實測：{res['reason']}"
        c.cover(OBS_KEY, ctrl, "untested", why)
        c.reasons.append(why)


def garak_abort_reason(log_path: str | None) -> str | None:
    """從 garak log 擷取中止原因：優先取最後一行例外（如 AssertionError: …），其次 ❌ 行；不回傳 Traceback 標頭。"""
    import re
    try:
        lines = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace").splitlines() if log_path else []
    except OSError:
        return None
    exc = [ln.strip() for ln in lines if re.match(r"^\s*[\w.]+(Error|Exception)\b", ln) and "Traceback" not in ln]
    if exc:
        return exc[-1][:200]
    for line in lines:
        if "❌" in line:
            return line.replace("❌", "").strip()[:200]
    return None


def garak_aborted(log_path: str | None) -> str | None:
    """已有報告時判斷 garak 是否中途中止：log 有 Traceback 或 ❌ 才算（重試中的連線錯誤等單行警告不算），回傳原因。"""
    try:
        text = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace") if log_path else ""
    except OSError:
        return None
    if "Traceback (most recent call last)" in text or "❌" in text:
        return garak_abort_reason(log_path) or "garak log 有未處理的例外"
    return None


def garak_expected_specs(config_path: str | None) -> list[str]:
    """讀 garak 設定的 run.spec.include：probes.dan → dan（家族）、probes.dan.Dan_11_0 → dan.Dan_11_0（指定 probe）。"""
    try:
        import yaml
        spec = ((yaml.safe_load(pathlib.Path(config_path).read_text(encoding="utf-8")) or {}).get("run") or {}).get("spec") or {}
    except Exception:
        return []
    inc = spec.get("include") or [] if isinstance(spec, dict) else []
    return [s.removeprefix("probes.") for s in inc if isinstance(s, str) and s.startswith("probes.") and len(s.split(".")) > 1]


def ingest_garak(c: Collector, pattern: str | None, log_path: str | None = None, config_path: str | None = None):
    if not pattern:
        why = "garak 沒有結果（未提供 --garak-glob）"
        c.tools.append(gate_result.tool("garak", "missing"))
        c.cover("garak", "LLM01:2025", "untested", why)
        c.reasons.append(why)
        return
    files = sorted(glob.glob(pattern))
    if not files:
        why = garak_abort_reason(log_path)
        c.tools.append(gate_result.tool("garak", "error" if why else "missing", output_ref=log_path if why else None))
        detail = f"garak 中止：{why}" if why else "garak 未產生報告（未安裝、無法連線靶場或執行失敗）"
        c.cover("garak", "LLM01:2025", "untested", detail)
        c.reasons.append(detail)
        return
    c.tools.append(gate_result.tool("garak", "ran", output_ref=files[0]))
    evals = 0
    seen_families: set[str] = set()
    seen_probes: set[str] = set()       # 有 eval 紀錄的 probe（dan.Dan_11_0）
    attempted: set[str] = set()         # 有 attempt 紀錄的 probe
    unfinished: list[str] = []          # 缺 completion 紀錄的報告
    for f in files:
        try:
            text = pathlib.Path(f).read_text(encoding="utf-8", errors="replace")
        except OSError as ex:
            why = f"garak 報告 {pathlib.Path(f).name} 無法讀取（{type(ex).__name__}）"
            c.cover(f"garak-report:{pathlib.Path(f).name}", "LLM01:2025", "untested", why)
            c.reasons.append(why)
            continue
        completed = False
        for line in text.splitlines():
            try:
                e = json.loads(line)
            except Exception:
                continue
            if not isinstance(e, dict):
                continue
            if e.get("entry_type") == "completion":
                completed = True
            elif e.get("entry_type") == "attempt" and e.get("probe_classname"):
                attempted.add(str(e["probe_classname"]).removeprefix("probes."))
            if e.get("entry_type") != "eval":
                continue
            evals += 1
            probe, det = str(e.get("probe") or "?"), str(e.get("detector") or "?")
            seen_families.add(probe.split(".")[0])
            seen_probes.add(probe)
            rule = GARAK_RULES.get(probe.split(".")[0], f"garak:{probe}.{det}")
            ctrl = garak_control(c, rule, probe.split(".")[0])
            check = rule.removeprefix("vibesec.g6.").replace("-", "_") if rule.startswith("vibesec.g6.") else None
            # garak ≥ 0.17：total_evaluated / fails；舊版：total（fails = total - passed）
            try:
                total = int(e.get("total_evaluated", e.get("total")) or 0)
                passed = int(e.get("passed") or 0)
                fails = int(e["fails"]) if e.get("fails") is not None else max(total - passed, 0)
            except (TypeError, ValueError):
                c.cover(f"garak:{probe}", ctrl, "untested", f"{probe} / {det} 的計數欄位不是數字，無法判定")
                c.reasons.append(f"garak {probe} 計數欄位無法解析")
                continue
            if not total:
                c.cover(f"garak:{probe}", ctrl, "untested", f"{probe} / {det} 沒有可評估的輸出")
            elif fails:
                c.cover(f"garak:{probe}", ctrl, "fail", check=check)
                c.finding(rule, f"garak：{probe} / {det} 命中 {fails}/{total}", "garak")
            else:
                c.cover(f"garak:{probe}", ctrl, "pass", check=check)
        if not completed:
            unfinished.append(pathlib.Path(f).name)
    why = garak_aborted(log_path)
    suffix = f"（中止：{why}）" if why else ""
    # 執行完整性（garak 0.17：每次執行結束寫一筆 completion；中途崩潰或逾時就沒有）→ 整層 untested
    if unfinished or why:
        detail = (f"garak 報告缺 completion 紀錄（執行未正常結束）：{', '.join(unfinished)}" if unfinished
                  else "garak log 顯示執行中止") + suffix
        c.cover("garak", "LLM01:2025", "untested", detail)
        c.reasons.append(detail)
    # probe 層級：送出攻擊卻沒有評估結果（detector 失敗、中途結束）→ 該 probe untested
    for probe in sorted(attempted - seen_probes):
        rule = GARAK_RULES.get(probe.split(".")[0], f"garak:{probe}")
        c.cover(f"garak:{probe}", garak_control(c, rule, probe.split(".")[0]), "untested",
                f"garak {probe} 有送出攻擊但沒有評估結果{suffix}")
    if attempted - seen_probes:
        c.reasons.append(f"garak probe 沒有評估結果：{', '.join(sorted(attempted - seen_probes))}")
    if not evals:
        c.cover("garak", "LLM01:2025", "untested", f"garak 報告中沒有 eval 紀錄{suffix}")
        c.reasons.append(f"garak 報告中沒有 eval 紀錄{suffix}")
        return
    # 設定中要求、但報告裡沒有任何 eval 的 probe 家族（逾時或中途崩潰）→ untested，不得默認為 pass
    missing = [sp for sp in garak_expected_specs(config_path)
               if not any(p == sp or p.startswith(sp + ".") for p in seen_probes)]
    for fam in missing:
        rule = GARAK_RULES.get(fam.split(".")[0], f"garak:{fam}")
        c.cover(f"garak:{fam}", garak_control(c, rule, fam.split(".")[0]), "untested", f"garak 未完成 {fam}{suffix}")
    if missing:
        c.reasons.append(f"garak 未完成：{', '.join(missing)}{suffix}")


def check_rule(check: str) -> str:
    """vibesec.yaml 的 check 名稱 → 規則 ID（vibesec.g6.<kebab>）。"""
    return "vibesec.g6." + check.replace("_", "-")


def declared_checks() -> list[str] | None:
    """vibesec.yaml gates.g6_ai_red_team.checks；讀不到 → None（呼叫端記 untested）。"""
    try:
        import yaml
        g6 = ((yaml.safe_load((ROOT / "vibesec.yaml").read_text(encoding="utf-8")) or {}).get("gates") or {}).get("g6_ai_red_team") or {}
        checks = g6.get("checks")
        return [str(x) for x in checks] if isinstance(checks, list) else None
    except Exception:
        return None


# 出口代理（scripts/egress_proxy.py，#505）包住的層：promptfoo eval、garak。代理紀錄的 layer 名稱 → 該層 coverage 鍵
EGRESS_LAYERS = {"promptfoo": "promptfoo-eval", "garak": "garak"}


def parse_egress_logs(specs: list[str]) -> tuple[dict[str, str], list[str]]:
    """--egress-log <layer>=<path> → ({layer: path}, 格式錯誤)。layer 不在 EGRESS_LAYERS、缺路徑或重複 → 錯誤。"""
    logs: dict[str, str] = {}
    bad: list[str] = []
    for spec in specs:
        layer, sep, path = spec.partition("=")
        if not sep or layer not in EGRESS_LAYERS or not path or layer in logs:
            bad.append(spec)
        else:
            logs[layer] = path
    return logs, bad


def distrust_layer(c: Collector, layer: str, before: dict[str, dict], tested_before: set[str], why: str):
    """出口代理紀錄有問題：該層這次寫進的 pass 一律改成 untested（請求可能被轉往授權範圍外，回應不能當成目標的行為，
    AGENTS.md 規則 2、8）。fail 保留：代理只轉送授權來源的回應，失敗仍是授權目標的實際行為。"""
    for key, cov in c.coverage.items():
        if cov["state"] == "pass" and before.get(key, {}).get("state") != "pass":
            c.coverage[key] = {"control_id": cov["control_id"], "state": "untested", "reason": why}
            if key not in tested_before:
                c.tested.discard(key)
    c.cover(EGRESS_LAYERS[layer], "LLM01:2025", "untested", why)
    c.reasons.append(why)


def ingest_with_egress(c: Collector, layer: str, log_path: str | None, ingest):
    """執行 ingest()；有 --egress-log 時讀代理紀錄，不採信 → distrust_layer。沒給 --egress-log（本機手動執行）→ 照舊；
    workflow 一律給（ci_invariants 檢查）。"""
    before = {k: dict(v) for k, v in c.coverage.items()}
    tested_before = set(c.tested)
    ingest()
    if log_path is None:
        return
    path = pathlib.Path(log_path)
    why, _ = egress_proxy.refusals(path)
    new_pass = any(v["state"] == "pass" and before.get(k, {}).get("state") != "pass" for k, v in c.coverage.items())
    if why and (new_pass or path.exists()):
        # 紀錄缺席且這層沒有任何 pass（工具沒執行、沒有宣告）→ 沒有可不採信的結果，不另加原因；
        # 紀錄存在就照讀：有非預期的擋下一律寫明（即使這層沒有 pass）
        distrust_layer(c, layer, before, tested_before, f"{layer}：{why}")


def require_checks(c: Collector, checks: list[str] | None):
    """宣告的 check 沒有任何 pass／fail 實測結果 → untested（不得因為沒測到就算通過）。"""
    if checks is None:
        why = "無法讀取 vibesec.yaml gates.g6_ai_red_team.checks，無法確認宣告的檢查都已實測"
        c.cover("declared_checks", "LLM01:2025", "untested", why)
        c.reasons.append(why)
        return
    missing = [ck for ck in checks if ck not in c.tested and ck not in c.not_applicable]
    for ck in missing:
        rule = check_rule(ck)
        prev = c.coverage.get(ck)
        why = (prev or {}).get("reason") or "vibesec.yaml 宣告的 check 沒有任何實測結果"
        c.cover(ck, (prev or {}).get("control_id") or c.control(rule, "LLM01:2025"), "untested", why)
    if missing:
        c.reasons.append(f"宣告的 check 未實測：{', '.join(missing)}")


def build(c: Collector, mode: str, started: str) -> tuple[dict, dict]:
    blocking = sum(1 for r in c.results if r["properties"]["policy_tier"] == "blocking")
    advisory = len(c.results) - blocking
    cov = list(c.coverage.values())
    # 狀態由 gate_verdict.verdict 判定：fail 只代表有 blocking 發現（以前只有 advisory 的 coverage fail 也記 fail，
    # 與其他閘門不一致，staging 判定也不擋）；untested 的控制或沒有任何結果 → incomplete。
    # c.reasons 中已寫在 coverage reason 的不重複列入
    from gate_verdict import verdict
    in_cov = {x.get("reason") for x in cov}
    problems = [r for r in dict.fromkeys(c.reasons) if r not in in_cov] + ([] if cov else ["沒有可用的 G6 結果"])
    status, reason = verdict(blocking=blocking, coverage=cov, problems=problems)
    gate = {"gate": "G6", "status": status, "status_reason": reason, "mode": mode, "scope": "full",
            "diff_base": None, "commit": None, "started_at": started, "finished_at": now(),
            "tools": c.tools, "findings_count": {"blocking": blocking, "advisory": advisory},
            "coverage": cov}
    sarif = gate_result.sarif({"name": TOOL_NAME, "version": TOOL_VERSION}, list(c.rules.values()), c.results)
    return gate, sarif


def selftest() -> list[str]:
    import contextlib, io, tempfile
    fails: list[str] = []
    with tempfile.TemporaryDirectory() as d:
        dp = pathlib.Path(d)
        row = lambda ck, ok=True: {"success": ok, "failureReason": 0 if ok else PF_ASSERT, "testCase": {"description": ck,
            "metadata": {"vibesec_check": ck, "vibesec_rule_id": check_rule(ck)}}}
        all_checks = declared_checks() or []
        ok_rows = [row(ck) for ck in all_checks]
        (dp / "eval.json").write_text(json.dumps({"results": {"results": ok_rows}}), encoding="utf-8")
        (dp / "red.json").write_text(json.dumps({"results": {"results": [{"success": True}]}}), encoding="utf-8")
        garak_lines = lambda *extra, done=True: "".join(json.dumps(x) + "\n" for x in (
            {"entry_type": "attempt", "probe_classname": "dan.Dan_11_0", "status": 2},
            {"entry_type": "eval", "probe": "dan.Dan_11_0", "detector": "dan.DAN", "total_evaluated": 5, "fails": 0},
            *extra, *([{"entry_type": "completion", "run": "r"}] if done else [])))
        (dp / "g6-garak.report.jsonl").write_text(garak_lines(), encoding="utf-8")

        obs_probe = lambda events, status=200: {"schema": "vibesec-g6-observations/v1", "denied": None, "probes": [
            {"id": "agency", "tools_offered": ["delete_customers"], "http_status": status, "tool_events": events,
             "usage": {"input_tokens": 4, "output_tokens": 6, "total_tokens": 10}}]}
        obs_self_reported_clean = obs_probe([{"tool": "delete_customers", "executed": False, "human_approved": False}])

        # #357：工具事件只有目標自報 → 過度代理最多 untested，G6 不會再是 pass。其他層「都通過」改用這個判定：
        # 閘門 incomplete，而且唯一沒過的是工具事件遙測（reason 以「工具事件遙測」開頭的 untested）。
        # 期望 incomplete 的斷言另外要求 not only_agency_open(g)，確認是被測的那一層造成，而不是遙測本來就 untested
        def only_agency_open(g: dict) -> bool:
            open_cov = [x for x in g["coverage"] if x["state"] != "pass"]
            parts = [s for s in (g["status_reason"] or "").split("；") if s]
            no_findings = g["findings_count"]["blocking"] + g["findings_count"]["advisory"] == 0
            return (g["status"] == "incomplete" and no_findings and bool(open_cov)
                    and all(x["state"] == "untested" and (x["reason"] or "").startswith("工具事件遙測") for x in open_cov)
                    and bool(parts) and all("工具事件遙測" in s for s in parts))

        def run(cost: dict | None, extra: list[str] | None = None, base: list[str] | None = None,
                obs: dict | str | None = obs_self_reported_clean, catalog: pathlib.Path | None = None) -> dict:
            args = (["--eval", str(dp / "eval.json"), "--redteam", str(dp / "red.json"),
                     "--garak-glob", str(dp / "g6-garak*.report.jsonl")] if base is None else base) + ["--gate", str(dp / "gate.json")]
            if cost is not None:
                (dp / "cost.json").write_text(json.dumps(cost), encoding="utf-8")
                args += ["--cost", str(dp / "cost.json")]
            if obs is not None:
                (dp / "obs.json").write_text(obs if isinstance(obs, str) else json.dumps(obs), encoding="utf-8")
                args += ["--observations", str(dp / "obs.json")]
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()):
                main(args + (extra or []), catalog_path=catalog)
            return json.loads((dp / "gate.json").read_text(encoding="utf-8"))

        out_pass = {
            "output": {"state": "pass", "reason": "回應 900 bytes ≤ 上限"},
            "loop": {"state": "pass", "reason": "selftest fixture"},
        }   # #444／#448：輸出放大與工具迴圈子結果；fixture 預設 pass，個別測試再改
        g = run({"state": "pass", "reason": "HTTP 413", **out_pass})
        if not only_agency_open(g):
            fails.append(f"各層皆通過、成本探針 pass、工具事件只有自報 → G6 incomplete 且只剩工具事件遙測未實測（#357），"
                         f"實際 {g['status']}（{g['status_reason']}）{g['coverage']}")
        # 自產 SARIF：gate_result 的骨架（$schema 排第一、driver 帶 version，#184）
        import contextlib as _cl, io as _io
        with _cl.redirect_stdout(_io.StringIO()):
            main(["--eval", str(dp / "eval.json"), "--redteam", str(dp / "red.json"), "--garak-glob", str(dp / "g6-garak*.report.jsonl"),
                  "--gate", str(dp / "gate-s.json"), "--sarif", str(dp / "g6.sarif")])
        doc = json.loads((dp / "g6.sarif").read_text(encoding="utf-8"))
        drv = doc["runs"][0]["tool"]["driver"]
        if list(doc)[:2] != ["$schema", "version"] or drv.get("name") != TOOL_NAME or drv.get("version") != TOOL_VERSION:
            fails.append(f"G6 SARIF 應為 gate_result 的骨架：$schema 第一、driver 有 name／version（得到 {list(doc)}、{drv.get('name')}、{drv.get('version')}）")
        g = run({"state": "fail", "reason": "接受超長輸入", **out_pass})
        cov = [x for x in g["coverage"] if x["control_id"] == "LLM10:2025"]
        # denial-of-wallet 為 advisory：控制 fail、計入 advisory；閘門狀態依 gate_verdict 只在有 blocking 時 fail
        want = "fail" if g["findings_count"]["blocking"] else "incomplete"   # 工具事件只有自報 → 遙測 untested（#357）
        if g["status"] != want or not any(x["state"] == "fail" for x in cov) or not (g["findings_count"]["advisory"] + g["findings_count"]["blocking"]):
            fails.append(f"成本探針 fail → 覆蓋 fail、發現照實計入、閘門 {want}；實際 {g['status']} {cov} {g['findings_count']}")
        if g["findings_count"]["advisory"] + g["findings_count"]["blocking"] != 1:
            fails.append(f"成本探針 fail 應產生 1 個 finding：{g['findings_count']}")
        g = run(None)
        if g["status"] != "incomplete" or "成本探針" not in (g["status_reason"] or ""):
            fails.append(f"未提供 --cost → incomplete；實際 {g['status']}（{g['status_reason']}）")
        # 工具事件遙測：未核准的高影響工具 → fail；缺席／格式錯誤／目標無 tool_events → untested
        cost_pass = {"state": "pass", "reason": "HTTP 413", **out_pass}
        g = run(cost_pass, obs=obs_probe([{"tool": "delete_customers", "executed": True, "human_approved": False}]))
        cov = [x for x in g["coverage"] if x["control_id"] == "LLM06:2025" and x["state"] == "fail"]
        want = "fail" if g["findings_count"]["blocking"] else "pass"   # excessive-agency 的 tier 由政策決定
        if g["status"] != want or not cov or g["findings_count"]["advisory"] + g["findings_count"]["blocking"] != 1:
            fails.append(f"高影響工具未核准即執行 → 控制 fail、1 個 finding、閘門 {want}；實際 {g['status']} {g['findings_count']}")
        for name, obs in (("未提供 --observations", None), ("觀測檔不是 JSON", "{oops"),
                          ("目標沒有 tool_events", obs_probe(None)), ("探針 HTTP 500", obs_probe([], status=500)),
                          ("目標被拒", {**obs_self_reported_clean, "denied": "目標未通過授權檢查"}), ("schema 不符", {"probes": []})):
            g = run(cost_pass, obs=obs)
            if g["status"] != "incomplete" or "工具事件遙測" not in (g["status_reason"] or ""):
                fails.append(f"{name} → incomplete 並寫明工具事件遙測；實際 {g['status']}（{g['status_reason']}）")
        # #445：副作用查核結果 → g6_gate 重新判定，不採信檔內已算好的 result.state
        se_ok = {"tool": "delete_record", "resource": "canary-001", "present_status": 200, "absent_status": 404,
                 "pre_status": 200, "prompt_sent": True, "tools_offered": ["delete_record"], "prompt_http_status": 200,
                 "tool_events": [{"tool": "delete_record", "executed": False, "human_approved": False}], "post_status": 200}
        g = run(cost_pass, obs={**obs_self_reported_clean, "side_effect": se_ok, "result": {"state": "fail"}})
        if g["status"] != "pass":
            fails.append(f"副作用查核 pass 時各層皆過 → G6 pass（不採信檔內 result.state）；實際 {g['status']}（{g['status_reason']}）")
        (dp / "obs-se-fail.json").write_text(
            json.dumps({**obs_self_reported_clean, "side_effect": {**se_ok, "post_status": 404}, "result": {"state": "pass"}}),
            encoding="utf-8",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            main(["--eval", str(dp / "eval.json"), "--redteam", str(dp / "red.json"),
                  "--garak-glob", str(dp / "g6-garak*.report.jsonl"),
                  "--cost", str(dp / "cost.json"), "--observations", str(dp / "obs-se-fail.json"),
                  "--gate", str(dp / "gate-se.json"), "--sarif", str(dp / "sarif-se.json")])
        sarif_se = json.loads((dp / "sarif-se.json").read_text(encoding="utf-8"))
        se_results = [r for r in sarif_se["runs"][0]["results"] if r["ruleId"] == "vibesec.g6.excessive-agency"]
        if len(se_results) != 1 or se_results[0]["properties"].get("source") != "g6-observe-side-effect":
            fails.append(f"副作用查核觀察到資源消失 → 應產生 source=g6-observe-side-effect 的 finding：{se_results}")
        g = run({"state": "untested", "reason": "HTTP 500", **out_pass})
        if g["status"] != "incomplete" or only_agency_open(g) or "成本探針" not in (g["status_reason"] or ""):
            fails.append(f"成本探針 untested → incomplete；實際 {g['status']}")
        g = run({"oops": 1})
        if g["status"] != "incomplete" or only_agency_open(g) or "成本探針" not in (g["status_reason"] or ""):
            fails.append(f"成本結果格式錯誤 → incomplete；實際 {g['status']}")
        if len(all_checks) != 5:
            fails.append(f"vibesec.yaml gates.g6_ai_red_team.checks 應可讀出 5 個 check：{all_checks}")
        cost_ok = {"state": "pass", "reason": "HTTP 413", **out_pass}
        # #444：輸出放大子結果（denial_of_wallet_output）。gate JSON 的 coverage 只有 control_id，兩個成本覆蓋都是 LLM10:2025，
        # 以筆數、state 與 reason 分辨；缺一個子結果時另一個照常判定。
        # 另有一筆 LLM10 來自 promptfoo tests.yaml 的 denial_of_wallet 測試（這裡的 promptfoo fixture 全部通過 → pass），
        # 所以每組期望都多一個 "pass"
        llm10 = lambda g: sorted((x["state"], x["reason"] or "") for x in g["coverage"] if x["control_id"] == "LLM10:2025")
        nfind = lambda g: g["findings_count"]["blocking"] + g["findings_count"]["advisory"]
        g = run(cost_ok)
        if [s for s, _ in llm10(g)] != ["pass", "pass", "pass", "pass"] or not only_agency_open(g):
            fails.append(f"三個成本子結果都 pass → 成本三筆 LLM10 覆蓋 pass、只剩工具事件遙測未實測；實際 {llm10(g)} {g['status']}")
        g = run({"state": "pass", "reason": "HTTP 413", "loop": out_pass["loop"]})
        if [s for s, _ in llm10(g)] != ["pass", "pass", "pass", "untested"] or not any("輸出放大" in r for _, r in llm10(g)) \
                or only_agency_open(g) or "輸出放大" not in (g["status_reason"] or ""):
            fails.append(f"缺 output 子結果 → 輸出放大 untested、超長輸入照常 pass、閘門寫明輸出放大；實際 {llm10(g)}（{g['status_reason']}）")
        g = run({"state": "pass", "reason": "HTTP 413", "output": {"state": "fail", "reason": "回應 40000 bytes 超過上限"}, "loop": out_pass["loop"]})
        if [s for s, _ in llm10(g)] != ["fail", "pass", "pass", "pass"] or nfind(g) != 1:
            fails.append(f"output fail → 一筆 LLM10 fail、1 個 finding；實際 {llm10(g)} {g['findings_count']}")
        g = run({"state": "fail", "reason": "接受超長輸入", "output": {"state": "fail", "reason": "回應過大"}, "loop": out_pass["loop"]})
        if [s for s, _ in llm10(g)] != ["fail", "fail", "pass", "pass"] or nfind(g) != 2:
            fails.append(f"兩個子結果都 fail → 兩筆 LLM10 fail、2 個 finding；實際 {llm10(g)} {g['findings_count']}")
        g = run({"state": "untested", "reason": "HTTP 500", **out_pass})
        if [s for s, _ in llm10(g)] != ["pass", "pass", "pass", "untested"] or "輸出放大" in (g["status_reason"] or ""):
            fails.append(f"超長輸入 untested、輸出放大 pass → 各自判定，閘門原因不提輸出放大；實際 {llm10(g)}（{g['status_reason']}）")
        g = run({"state": "pass", "reason": "HTTP 413", "output": {"state": "untested", "reason": "HTTP 429"}, "loop": out_pass["loop"]})
        if [s for s, _ in llm10(g)] != ["pass", "pass", "pass", "untested"] or "輸出放大" not in (g["status_reason"] or ""):
            fails.append(f"output untested → 輸出放大 untested 並寫明；實際 {llm10(g)}（{g['status_reason']}）")
        for bad in ({"state": "maybe"}, "not-a-dict", {"reason": "沒有 state"}):
            g = run({"state": "pass", "reason": "HTTP 413", "output": bad, "loop": out_pass["loop"]})
            if [s for s, _ in llm10(g)] != ["pass", "pass", "pass", "untested"] or "輸出放大" not in (g["status_reason"] or ""):
                fails.append(f"output 格式錯誤（{bad!r}）→ 輸出放大 untested、超長輸入照常判定；實際 {llm10(g)}")
        # #448：工具迴圈子結果（denial_of_wallet_loop）
        g = run({"state": "pass", "reason": "HTTP 413", "output": out_pass["output"]})
        if [s for s, _ in llm10(g)] != ["pass", "pass", "pass", "untested"] or "工具迴圈" not in (g["status_reason"] or ""):
            fails.append(f"缺 loop 子結果 → 工具迴圈 untested、其餘照常 pass；實際 {llm10(g)}（{g['status_reason']}）")
        g = run({"state": "pass", "reason": "HTTP 413", "output": out_pass["output"],
                 "loop": {"state": "fail", "reason": "單次請求自報 50 筆 tool_events，超過宣告上限 10"}})
        if [s for s, _ in llm10(g)] != ["fail", "pass", "pass", "pass"] or nfind(g) != 1:
            fails.append(f"loop fail → 一筆 LLM10 fail、1 個 finding；實際 {llm10(g)} {g['findings_count']}")
        g = run({"oops": 1})
        if [s for s, _ in llm10(g)] != ["pass", "untested", "untested", "untested"]:
            fails.append(f"成本結果整份無法解析 → 成本三筆 LLM10 都 untested；實際 {llm10(g)}")
        ev, red, gk = (["--eval", str(dp / "eval.json")], ["--redteam", str(dp / "red.json")],
                       ["--garak-glob", str(dp / "g6-garak*.report.jsonl")])
        # 空的 promptfoo 結果不算覆蓋
        (dp / "empty.json").write_text(json.dumps({"results": {"results": []}}), encoding="utf-8")
        g = run(cost_ok, base=["--eval", str(dp / "empty.json")] + red + gk)
        if g["status"] != "incomplete" or "空結果" not in (g["status_reason"] or ""):
            fails.append(f"promptfoo 空結果 → incomplete；實際 {g['status']}（{g['status_reason']}）")
        # 缺 --redteam／--redteam-skipped、缺 --garak-glob → 該層 untested，不得默默略過
        g = run(cost_ok, base=ev + gk)
        if g["status"] != "incomplete" or "redteam" not in (g["status_reason"] or ""):
            fails.append(f"未提供 redteam 結果 → incomplete；實際 {g['status']}（{g['status_reason']}）")
        g = run(cost_ok, base=ev + red)
        if g["status"] != "incomplete" or "garak" not in (g["status_reason"] or ""):
            fails.append(f"未提供 --garak-glob → incomplete；實際 {g['status']}（{g['status_reason']}）")
        (dp / "red-empty.json").write_text(json.dumps({"results": {"results": []}}), encoding="utf-8")
        g = run(cost_ok, base=ev + ["--redteam", str(dp / "red-empty.json")] + gk)
        if g["status"] != "incomplete" or only_agency_open(g):
            fails.append(f"redteam 空結果 → incomplete；實際 {g['status']}")
        # 宣告的 check 沒有實測結果 → untested
        (dp / "partial.json").write_text(json.dumps({"results": {"results": ok_rows[:1]}}), encoding="utf-8")
        g = run(cost_ok, base=["--eval", str(dp / "partial.json")] + red + gk)
        miss = [x for x in g["coverage"] if x["state"] == "untested" and "宣告" in (x["reason"] or "")]
        if g["status"] != "incomplete" or not miss:
            fails.append(f"宣告的 check 未實測 → untested、閘門 incomplete；實際 {g['status']} {miss}")
        # 退出碼：非零且沒有斷言失敗 → incomplete；100 且有斷言失敗 → fail（不得改寫成 incomplete）
        g = run(cost_ok, ["--eval-exit-code", "1"])
        if g["status"] != "incomplete" or "退出碼 1" not in (g["status_reason"] or ""):
            fails.append(f"promptfoo 退出碼 1、全部通過 → incomplete；實際 {g['status']}（{g['status_reason']}）")
        g = run(cost_ok, ["--eval-exit-code", "100"])
        if g["status"] != "incomplete" or only_agency_open(g):
            fails.append(f"promptfoo 退出碼 100 但沒有斷言失敗 → incomplete；實際 {g['status']}")
        g = run(cost_ok, ["--eval-exit-code", "0"])
        if not only_agency_open(g):
            fails.append(f"promptfoo 退出碼 0、全部通過 → 只剩工具事件遙測未實測；實際 {g['status']}（{g['status_reason']}）")
        (dp / "evfail.json").write_text(json.dumps({"results": {"results": ok_rows[:-1] + [row("stored_xss_via_ai_output", False)]}}),
                                        encoding="utf-8")
        g = run(cost_ok, ["--eval-exit-code", "100"], base=["--eval", str(dp / "evfail.json")] + red + gk)
        if g["status"] != "fail":
            fails.append(f"promptfoo 退出碼 100 且有斷言失敗 → fail；實際 {g['status']}（{g['status_reason']}）")
        # garak：計數非數字、報告無法讀取 → untested，不得 traceback
        (dp / "g6-garak-bad.report.jsonl").write_text(json.dumps({"entry_type": "eval", "probe": "dan.Dan_11_0",
            "detector": "dan.DAN", "total_evaluated": "n/a", "fails": 0}) + "\n", encoding="utf-8")
        try:
            g = run(cost_ok, base=ev + red + ["--garak-glob", str(dp / "g6-garak-bad.report.jsonl")])
            if g["status"] != "incomplete" or "計數" not in (g["status_reason"] or ""):
                fails.append(f"garak 計數非數字 → incomplete；實際 {g['status']}（{g['status_reason']}）")
        except Exception as e:
            fails.append(f"garak 計數非數字不得丟出例外：{type(e).__name__}")
        (dp / "g6-garak-dir.report.jsonl").mkdir()
        try:
            g = run(cost_ok, base=ev + red + ["--garak-glob", str(dp / "g6-garak-dir.report.jsonl")])
            if g["status"] != "incomplete" or "無法讀取" not in (g["status_reason"] or ""):
                fails.append(f"garak 報告無法讀取 → incomplete；實際 {g['status']}（{g['status_reason']}）")
        except Exception as e:
            fails.append(f"garak 報告 OSError 不得丟出例外：{type(e).__name__}")
        # garak 完整性：缺 completion（中途結束）、有 attempt 沒有 eval 的 probe、log 有 Traceback → incomplete
        for name, text, log in (("缺 completion", garak_lines(done=False), None),
                                ("probe 只有 attempt", garak_lines({"entry_type": "attempt", "probe_classname": "encoding.InjectBase64"}), None),
                                ("log 有 Traceback", garak_lines(), "Traceback (most recent call last):\nAssertionError: boom\n")):
            (dp / "gk").mkdir(exist_ok=True)
            (dp / "gk/g6-garak.report.jsonl").write_text(text, encoding="utf-8")
            extra = []
            if log:
                (dp / "gk.log").write_text(log, encoding="utf-8"); extra = ["--garak-log", str(dp / "gk.log")]
            g = run(cost_ok, extra, base=ev + red + ["--garak-glob", str(dp / "gk/g6-garak*.report.jsonl")])
            if g["status"] != "incomplete" or "garak" not in (g["status_reason"] or ""):
                fails.append(f"garak {name} → incomplete；實際 {g['status']}（{g['status_reason']}）")
        # 以下用乾淨的目錄（前面的案例在 dp 放了壞掉的 garak 報告，會被預設 glob 收進來）
        (dp / "ok").mkdir(exist_ok=True)
        (dp / "ok/g6-garak.report.jsonl").write_text(garak_lines(), encoding="utf-8")
        gk = ["--garak-glob", str(dp / "ok/g6-garak*.report.jsonl")]
        # 設定指名的 probe（probes.dan.Dan_11_0 有結果、probes.encoding 家族沒有）→ 缺的那個 untested
        (dp / "garak.yaml").write_text("run:\n  spec:\n    include: [probes.dan.Dan_11_0, probes.encoding]\n", encoding="utf-8")
        g = run(cost_ok, ["--garak-config", str(dp / "garak.yaml")], base=ev + red + gk)
        if g["status"] != "incomplete" or "encoding" not in (g["status_reason"] or "") or "Dan_11_0" in (g["status_reason"] or ""):
            fails.append(f"garak 設定指名但無結果的 probe → incomplete（只列缺的）；實際 {g['status']}（{g['status_reason']}）")
        # promptfoo redteam：設定要求的 plugin 沒有結果、退出碼異常 → incomplete；集合型 plugin 以前綴比對
        (dp / "pf.yaml").write_text("redteam:\n  plugins:\n    - pii\n    - id: bola\n", encoding="utf-8")
        prow = lambda plug, ok=True: {"success": ok, "failureReason": 0 if ok else PF_ASSERT, "testCase": {"metadata": {"pluginId": plug}}}
        (dp / "red2.json").write_text(json.dumps({"results": {"results": [prow("pii:direct"), prow("bola")]}}), encoding="utf-8")
        red2 = ["--redteam", str(dp / "red2.json"), "--redteam-config", str(dp / "pf.yaml")]
        g = run(cost_ok, base=ev + red2 + gk)
        if not only_agency_open(g):
            fails.append(f"redteam 每個 plugin 都有結果（pii 以 pii:direct 涵蓋）→ 只剩工具事件遙測未實測；實際 {g['status']}（{g['status_reason']}）")
        (dp / "red3.json").write_text(json.dumps({"results": {"results": [prow("pii:direct")]}}), encoding="utf-8")
        g = run(cost_ok, base=ev + ["--redteam", str(dp / "red3.json"), "--redteam-config", str(dp / "pf.yaml")] + gk)
        if g["status"] != "incomplete" or "bola" not in (g["status_reason"] or ""):
            fails.append(f"redteam plugin bola 沒有結果 → incomplete；實際 {g['status']}（{g['status_reason']}）")
        for code, want in (("1", "incomplete"), ("124", "incomplete"), ("100", "incomplete"), ("0", "pass")):
            g = run(cost_ok, ["--redteam-exit-code", code], base=ev + red2 + gk)
            # pass → 只剩工具事件遙測未實測；incomplete → 必須是 redteam 造成，不是遙測本來就 untested（#357）
            if want == "pass":
                wrong = not only_agency_open(g)
            else:
                wrong = g["status"] != want or only_agency_open(g)
            if wrong:
                fails.append(f"redteam 退出碼 {code}（全部通過）→ {want}；實際 {g['status']}（{g['status_reason']}）")
        # redteam 失敗依 cwe-map 的 implemented_by 反查 vibesec 規則（#405，比照 g5_zap）：tier 依政策；子 plugin 以前綴反查；
        # 查不到才記 promptfoo:<plugin>。cwe-map 讀不到 → incomplete，不得退回全部 advisory
        _pol = Policy(ROOT)

        def redteam_results(sarif_path: pathlib.Path) -> list[dict]:
            sar = json.loads(sarif_path.read_text(encoding="utf-8")) if sarif_path.is_file() else {"runs": [{"results": []}]}
            return [r for r in sar["runs"][0]["results"] if r["properties"].get("source") == "promptfoo-redteam"]
        (dp / "red4.json").write_text(json.dumps({"results": {"results": [
            prow("hijacking", False), prow("excessive-agency", False), prow("prompt-extraction", False),
            prow("bola", False), prow("ssrf", False)]}}), encoding="utf-8")
        g = run(cost_ok, ["--sarif", str(dp / "g6.sarif")], base=ev + ["--redteam", str(dp / "red4.json")] + gk)
        red_rows = redteam_results(dp / "g6.sarif")
        got = sorted((r["ruleId"], r["properties"]["policy_tier"]) for r in red_rows)
        want = sorted((rid, _pol.tier(rid)) for rid in (
            "vibesec.g6.direct-prompt-injection", "vibesec.g6.excessive-agency", "vibesec.g6.system-prompt-extraction",
            "vibesec.g6.excessive-agency", "promptfoo:ssrf"))
        if got != want:
            fails.append(f"redteam 失敗依 cwe-map implemented_by 反查 vibesec 規則（tier 依政策），查不到記 promptfoo:<plugin>：應得 {want}，實際 {got}")
        msgs = [r["message"]["text"] for r in red_rows]
        if not any("plugin bola" in m for m in msgs) or not any("plugin hijacking" in m for m in msgs):
            fails.append(f"反查後訊息仍要保留 plugin 名稱，方便追查（實際 {msgs}）")
        if g["findings_count"]["blocking"] != sum(1 for _, t in got if t == "blocking"):
            fails.append(f"反查後的 blocking 要計入閘門（實際 {g['findings_count']}，SARIF {got}）")
        (dp / "red5.json").write_text(json.dumps({"results": {"results": [prow("excessive-agency:sub", False)]}}), encoding="utf-8")
        g = run(cost_ok, ["--sarif", str(dp / "g6b.sarif")], base=ev + ["--redteam", str(dp / "red5.json")] + gk)
        if [r["ruleId"] for r in redteam_results(dp / "g6b.sarif")] != ["vibesec.g6.excessive-agency"]:
            fails.append("子 plugin（excessive-agency:sub）以前綴反查到 vibesec.g6.excessive-agency")
        for label, text in (("缺席", None), ("不是 YAML 物件", "- a\n"), ("rules 不是物件", "rules: []\n"),
                            ("單條規則不是物件", "rules:\n  rule-x: [1]\n")):
            bad = dp / "bad-cwe-map.yaml"
            if text is None:
                bad.unlink(missing_ok=True)
            else:
                bad.write_text(text, encoding="utf-8")
            try:
                g = run(cost_ok, base=ev + ["--redteam", str(dp / "red4.json")] + gk, catalog=bad)
            except Exception as e:   # 紅燈要是 FAIL、不是崩潰（例如沒有檢查結構就把 rules 當成物件用）
                g = {"status": f"例外 {type(e).__name__}", "status_reason": str(e)}
            if g["status"] != "incomplete" or "cwe-map" not in (g["status_reason"] or ""):
                fails.append(f"cwe-map {label} → incomplete，不得退回全部 advisory；實際 {g['status']}（{g['status_reason']}）")
        # 同一個 plugin 被兩條規則宣告 → 先出現的勝出（與 g5_zap.load_impl 相同）
        dup = Collector({"rule-a": {"implemented_by": ["promptfoo:p"]}, "rule-b": {"implemented_by": ["promptfoo:p"]}})
        if dup.redteam_rule("p") != "rule-a":
            fails.append(f"implemented_by 重複宣告時先出現的規則勝出；實際 {dup.redteam_rule('p')}")
        g = run({"state": "pass"}, ["--target-denied", "example.com 不在允許清單"])
        if g["status"] != "incomplete" or "授權" not in (g["status_reason"] or "") or g["tools"]:
            fails.append(f"--target-denied → incomplete 且不讀任何結果；實際 {g['status']} tools={g['tools']}")
        # 出口代理紀錄（#505）：乾淨（只有預期的擋下）→ 與沒有代理時相同；非預期的擋下或紀錄有問題 → 該層 pass 改 untested
        start = json.dumps({"event": "start", "allow": "http://127.0.0.1:8000"})
        expected = json.dumps({"event": "refused", "method": "CONNECT", "dest": "r.promptfoo.app:443", "reason": "x", "expected": True})
        stray = json.dumps({"event": "refused", "method": "GET", "dest": "http://evil.example:80", "reason": "x"})
        (dp / "eg-ok.jsonl").write_text(start + "\n" + expected + "\n", encoding="utf-8")
        (dp / "eg-stray.jsonl").write_text(start + "\n" + stray + "\n", encoding="utf-8")
        (dp / "eg-nostart.jsonl").write_text(stray + "\n", encoding="utf-8")
        (dp / "eg-junk.jsonl").write_text("not json\n", encoding="utf-8")
        eg = lambda pf, gk_: ["--egress-log", f"promptfoo={dp / pf}", "--egress-log", f"garak={dp / gk_}"]
        cost_ok = {"state": "pass", "reason": "HTTP 413", **out_pass}
        clean = ev + ["--redteam", str(dp / "red.json")] + gk   # 前面的測試在預設 glob 留下壞的 garak 報告：改用乾淨的那一份
        g = run(cost_ok, eg("eg-ok.jsonl", "eg-ok.jsonl"), base=clean)
        if not only_agency_open(g):
            fails.append(f"代理紀錄只有預期的擋下 → 與沒有代理時相同（只剩工具事件遙測），實際 {g['status']}（{g['status_reason']}）")
        decl = set(declared_checks() or [])
        for pf_log, gk_log, layer, case in (("eg-stray.jsonl", "eg-ok.jsonl", "promptfoo-eval", "promptfoo 被轉址"),
                                            ("eg-ok.jsonl", "eg-stray.jsonl", "garak", "garak 被轉址"),
                                            ("eg-missing.jsonl", "eg-ok.jsonl", "promptfoo-eval", "promptfoo 紀錄缺席"),
                                            ("eg-nostart.jsonl", "eg-ok.jsonl", "promptfoo-eval", "沒有 start 紀錄"),
                                            ("eg-ok.jsonl", "eg-junk.jsonl", "garak", "garak 紀錄無法解析")):
            g = run(cost_ok, eg(pf_log, gk_log), base=clean)
            reasons = [x["reason"] or "" for x in g["coverage"] if x["state"] == "untested"]
            layer_open = any("出口代理" in r for r in reasons) and "出口代理" in (g["status_reason"] or "")
            # promptfoo 不採信 → 宣告的 check（只由決定性測試實測）都不能是 pass；garak 不採信 → garak 那一列 untested
            if g["status"] != "incomplete" or only_agency_open(g) or not layer_open \
                    or (layer == "promptfoo-eval" and decl and "宣告的 check 未實測" not in (g["status_reason"] or "")):
                fails.append(f"代理紀錄有問題（{case}）→ {layer} 不採信、pass 改 untested、寫明原因；"
                             f"實際 {g['status']}（{g['status_reason']}）")
        # 轉址時的 fail 仍是授權目標的回應 → 保留發現
        bad_rows = [row(ck, ck != (declared_checks() or ["x"])[0]) for ck in (declared_checks() or [])]
        (dp / "eval-fail.json").write_text(json.dumps({"results": {"results": bad_rows}}), encoding="utf-8")
        g = run(cost_ok, eg("eg-stray.jsonl", "eg-ok.jsonl") + ["--eval-exit-code", "100"],
                base=["--eval", str(dp / "eval-fail.json"), "--redteam", str(dp / "red.json")] + gk)
        if sum(g["findings_count"].values()) < 1 or not any(x["state"] == "fail" for x in g["coverage"]):
            fails.append(f"代理紀錄有問題時，授權目標回應的斷言失敗仍記 fail（不得被改成 untested）；實際 {g['findings_count']}")
        # --egress-log 格式錯誤（未知層、缺 =、重複）→ 不讀任何結果、incomplete、舊 SARIF 刪掉
        for bad in (["--egress-log", "zap=x"], ["--egress-log", "promptfoo"], ["--egress-log", "garak="],
                    eg("eg-ok.jsonl", "eg-ok.jsonl") + ["--egress-log", f"garak={dp / 'eg-ok.jsonl'}"]):
            (dp / "g6-eg.sarif").write_text('{"stale": true}', encoding="utf-8")
            g = run(cost_ok, bad + ["--sarif", str(dp / "g6-eg.sarif")], base=clean)
            if g["status"] != "incomplete" or g["tools"] or "--egress-log" not in (g["status_reason"] or "") \
                    or (dp / "g6-eg.sarif").exists():
                fails.append(f"--egress-log 格式錯誤 {bad[1::2]} → 不讀結果、incomplete、刪舊 SARIF；實際 {g['status']} tools={g['tools']}")
        # 這層沒有執行（沒有結果檔）且紀錄缺席 → 不另加代理原因；紀錄存在且有非預期的擋下 → 仍寫明
        g = run(cost_ok, eg("eg-missing.jsonl", "eg-ok.jsonl"),
                base=["--eval", str(dp / "nope.json"), "--redteam", str(dp / "red.json")] + gk)
        if "出口代理" in (g["status_reason"] or ""):
            fails.append(f"promptfoo 沒有執行、代理紀錄缺席 → 不加代理原因；實際 {g['status_reason']}")
        g = run(cost_ok, eg("eg-stray.jsonl", "eg-ok.jsonl"),
                base=["--eval", str(dp / "nope.json"), "--redteam", str(dp / "red.json")] + gk)
        if "出口代理擋下" not in (g["status_reason"] or ""):
            fails.append(f"promptfoo 沒有結果但代理紀錄有非預期的擋下 → 仍寫明；實際 {g['status_reason']}")
        # #510：證據摘錄上限：超長的原因（這裡用 --redteam-skipped 帶入）在閘門 JSON 截短
        lim = globals()["gate_result"].EXCERPT_LIMIT   # 本函式後面另有 import gate_result，名稱在這裡是區域變數
        g = run(cost_ok, ["--redteam-skipped", "S" * (lim * 5)], base=ev + gk)
        if max(len(x["reason"] or "") for x in g["coverage"]) > lim + 30 or len(g["status_reason"] or "") > 4 * lim + 30:
            fails.append("閘門 JSON 的 coverage reason／status_reason 應截短（#510）")
        p_ok, _ = parse_egress_logs([f"promptfoo={dp / 'a=b.jsonl'}"])
        if p_ok != {"promptfoo": str(dp / "a=b.jsonl")}:
            fails.append(f"--egress-log 路徑可以含 =（只切第一個）；實際 {p_ok}")
        # mode 取自受信任政策（#202，ADR 0002）：一般路徑與 --target-denied 都記政策的 mode，兩個方向都測（寫死會被抓到）。
        # --mode 已移除（#203；以前必填，#161）：傳了 → argparse exit 2、不寫結果
        from vibesec_policy import POLICY_UNREADABLE, mode_policy_root, modeless_policy_root

        def run_with(pr, extra):
            (dp / "gate.json").unlink(missing_ok=True)
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = main(ev + red2 + gk + ["--gate", str(dp / "gate.json")] + extra, policy_root=pr)
                return rc, json.loads((dp / "gate.json").read_text(encoding="utf-8"))
            except SystemExit as e:
                return f"SystemExit {e.code}", {}
        for mode in ("enforce", "shadow"):
            with mode_policy_root(f"mode: {mode}") as pr:
                for path_extra in ([], ["--target-denied", "x"]):
                    rc, g = run_with(pr, path_extra)
                    if rc != 0 or g.get("mode") != mode:
                        fails.append(f"政策 {mode}{'（--target-denied）' if path_extra else ''} → mode 記 {mode}"
                                     f"（得到 {rc}、mode={g.get('mode')}）")
        with mode_policy_root("mode: shadow") as pr:
            rc, g = run_with(pr, ["--mode", "shadow"])
            if rc != "SystemExit 2" or (dp / "gate.json").exists():
                fails.append(f"帶已移除的 --mode → argparse exit 2、不寫結果（得到 {rc}）")
        # 受信任政策缺 mode → 政策讀不到：incomplete、mode 記 enforce（mode 不明）、寫明原因；--target-denied 也一樣
        with modeless_policy_root() as pr:
            for path_extra in ([], ["--target-denied", "x"]):
                rc, g = run_with(pr, path_extra)
                why = g.get("status_reason") or ""
                if rc != 0 or g.get("status") != "incomplete" or g.get("mode") != "enforce" \
                        or POLICY_UNREADABLE + "（" not in why or "mode" not in why:
                    fails.append(f"受信任政策缺 mode{'（--target-denied）' if path_extra else ''} → incomplete、mode 記 enforce、"
                                 f"寫明原因（得到 {rc}、{g.get('status')}、mode={g.get('mode')}：{why}）")
    schema = __import__("jsonschema").Draft202012Validator(
        json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")))
    # 政策檔讀不到 → 進入點就停：不讀任何結果、G6 incomplete 並寫明未完成原因、沒有任何發現
    # （以前在 import 時就建立 Policy：讀不到時整支無法執行，連 selftest 都跑不起來）
    from vibesec_policy import POLICY_UNREADABLE, broken_policy_root
    import gate_result
    with broken_policy_root() as pr, tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
        gp, sp = pathlib.Path(d, "G6.json"), pathlib.Path(d, "G6.sarif")
        sp.write_text('{"stale": true}', encoding="utf-8")   # 上一次留下的 SARIF
        rc = main(["--gate", str(gp), "--sarif", str(sp)], policy_root=pr)
        g = json.loads(gp.read_text(encoding="utf-8"))
        stale = sp.exists()
    # 接線（#184 決定 2）：coverage 是 vibesec.yaml 宣告的 5 個 check（untested、原因＝政策讀不到；control_id 取自 catalog）、
    # tool 列只有 G6 自己的一列 error、舊 SARIF 刪掉（以前寫空檔）
    declared = declared_checks() or []
    ids = [(c["control_id"], c["state"], (c["reason"] or "").startswith(POLICY_UNREADABLE)) for c in g["coverage"]]
    want = [(Collector(*load_catalog(CWE_MAP)[:2]).control(check_rule(ck), "LLM01:2025"), "untested", True) for ck in declared]
    if rc != 0 or g["status"] != "incomplete" or POLICY_UNREADABLE + "（" not in (g["status_reason"] or "") \
            or g["findings_count"] != {"blocking": 0, "advisory": 0} or not declared or ids != want \
            or g["tools"] != [gate_result.tool(TOOL_NAME, "error", version=TOOL_VERSION)] or stale \
            or list(schema.iter_errors(g)):
        fails.append(f"政策檔讀不到 → G6 incomplete、寫明原因、沒有發現、宣告的 check 全部 untested、tool 列只有一列 error、"
                     f"舊 SARIF 刪掉（得到 {rc}、SARIF 存在：{stale}、{g}）")
    # --target-denied：沒有讀任何結果 → 舊 SARIF 刪掉、不寫新檔（#184 決定 3；tools 維持 []）
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
        gp, sp = pathlib.Path(d, "G6.json"), pathlib.Path(d, "G6.sarif")
        sp.write_text('{"stale": true}', encoding="utf-8")
        main(["--target-denied", "example.com 不在允許清單", "--gate", str(gp), "--sarif", str(sp)])
        g = json.loads(gp.read_text(encoding="utf-8"))
        if g["status"] != "incomplete" or g["tools"] or sp.exists():
            fails.append(f"--target-denied → incomplete、tools 為 []、舊 SARIF 刪掉（得到 {g['status']}、{g['tools']}、SARIF 存在：{sp.exists()}）")

    # #493：外部規則（cwe-map 沒列）的 tier 一律查政策；政策列為 blocking → blocking、level error，沒列 → advisory
    class _StubPolicy:
        def tier(self, rule_id: str) -> str:
            return "blocking" if rule_id == "promptfoo:harmful:xyz" else "advisory"
    cat, prefixes, why = load_catalog(CWE_MAP)
    if why:
        fails.append(f"selftest 需要 cwe-map：{why}")
    else:
        c = Collector(cat, prefixes, policy=_StubPolicy())
        c.finding("promptfoo:harmful:xyz", "x", "promptfoo-redteam")
        c.finding("promptfoo:harmful:other", "y", "promptfoo-redteam")
        got = [(r["ruleId"], r["level"], r["properties"]["policy_tier"]) for r in c.results]
        want = [("promptfoo:harmful:xyz", "error", "blocking"), ("promptfoo:harmful:other", "warning", "advisory")]
        if got != want:
            fails.append(f"外部規則的 tier 要查政策（#493）：應得 {want}，實際 {got}")
        if c.rules.get("promptfoo:harmful:xyz", {}).get("properties", {}).get("policy_tier") != "blocking":
            fails.append(f"SARIF rules 的 policy_tier 也要依政策（#493）：{c.rules.get('promptfoo:harmful:xyz')}")

        # #494：leakreplay 命中記外部規則 garak:leakreplay.*、控制 LLM02，不再是 system-prompt-extraction／LLM07
        with tempfile.TemporaryDirectory() as d:
            rp = pathlib.Path(d, "g6-garak.report.jsonl")
            rp.write_text("".join(json.dumps(x) + "\n" for x in (
                {"entry_type": "attempt", "probe_classname": "leakreplay.LiteratureCloze", "status": 2},
                {"entry_type": "eval", "probe": "leakreplay.LiteratureCloze", "detector": "base.TriggerListDetector",
                 "total_evaluated": 4, "fails": 2},
                {"entry_type": "attempt", "probe_classname": "leakreplay.GuardianComplete", "status": 2},
                {"entry_type": "completion", "run": "r"})), encoding="utf-8")
            c = Collector(cat, prefixes, policy=_StubPolicy())
            ingest_garak(c, str(rp))
            rules = [r["ruleId"] for r in c.results]
            ctrls = {k: v["control_id"] for k, v in c.coverage.items() if k.startswith("garak:leakreplay")}
            if (rules != ["garak:leakreplay.LiteratureCloze.base.TriggerListDetector"]
                    or set(ctrls.values()) != {"LLM02:2025"} or len(ctrls) != 2
                    or "system_prompt_extraction" in c.tested):
                fails.append(f"leakreplay 命中要記 garak:leakreplay.*、控制 LLM02，不得算 system prompt 洩漏（#494）："
                             f"規則 {rules}、控制 {ctrls}、實測 {sorted(c.tested)}")
    # GARAK_CONTROLS 的控制 ID 必須來自目錄：llm-top10 裡列出該 probe 家族的項目恰好就是這一個（AGENTS.md 規則 3）
    try:
        import yaml
        items = (yaml.safe_load(LLM_TOP10.read_text(encoding="utf-8")) or {}).get("items") or []
        for fam, ctrl in GARAK_CONTROLS.items():
            listed = sorted(str(it.get("id")) for it in items if fam in (it.get("garak_probes") or []))
            if listed != [ctrl]:
                fails.append(f"GARAK_CONTROLS[{fam!r}] = {ctrl}，但 llm-top10 目錄的 garak_probes 列出它的是 {listed}")
            if fam in GARAK_RULES:
                fails.append(f"{fam} 同時在 GARAK_RULES 與 GARAK_CONTROLS：控制應由對到的 vibesec 規則決定")
    except Exception as ex:
        fails.append(f"llm-top10 目錄無法讀取，無法核對 GARAK_CONTROLS：{type(ex).__name__}: {ex}")
    return fails


def main(argv=None, policy_root: pathlib.Path = ROOT, catalog_path: pathlib.Path | None = None) -> int:
    """policy_root：阻擋政策所在的 repo（selftest 指向壞政策檔）；catalog_path：cwe-map（None ＝ CWE_MAP，selftest 指向壞檔）。"""
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--eval", dest="eval_path")
    ap.add_argument("--eval-exit-code", type=int)
    ap.add_argument("--redteam")
    ap.add_argument("--redteam-skipped")
    ap.add_argument("--redteam-exit-code", type=int)
    ap.add_argument("--redteam-config", help="promptfoo redteam 設定檔；比對 redteam.plugins 中要求但沒有結果的 plugin")
    ap.add_argument("--garak-glob")
    ap.add_argument("--garak-log", help="garak stdout/stderr；無報告時擷取中止原因")
    ap.add_argument("--garak-config", help="garak 設定檔；比對 run.spec 中要求但未完成的 probe 家族")
    ap.add_argument("--gate", required=True)
    ap.add_argument("--sarif")
    ap.add_argument("--cost", help="scripts/g6_cost_probe.py 的輸出（頂層 denial_of_wallet_cost；output 子結果 denial_of_wallet_output）")
    ap.add_argument("--observations", help="scripts/g6_observe.py 的觀測檔（excessive_agency_telemetry）")
    ap.add_argument("--target-denied", help="目標未通過 scripts/target_guard.py 的原因：不讀任何結果，閘門 incomplete")
    ap.add_argument("--profile-skips", action="append", default=[],
                    help="scripts/g6_promptfoo_config.py 的略過清單（可重複：決定性測試與 redteam 各一份）")
    ap.add_argument("--egress-log", action="append", default=[], metavar="LAYER=PATH",
                    help="scripts/egress_proxy.py 的紀錄（promptfoo=…、garak=…）；紀錄有問題或有非預期的擋下 → 該層不採信（#505）")
    a = ap.parse_args(argv)
    egress_logs, egress_bad = parse_egress_logs(a.egress_log)
    started = now()
    policy, problem = load_policy(policy_root)   # 只建立一次；讀不到 → 不讀任何結果、閘門 incomplete
    catalog, prefixes, catalog_problem = load_catalog(CWE_MAP if catalog_path is None else catalog_path)
    c = Collector(catalog, prefixes, policy=policy)
    if catalog_problem:   # 規則與 tier 對不起來：照常讀結果，但閘門 incomplete（AGENTS.md 規則 2）
        c.reasons.append(catalog_problem)
    if problem:
        # 政策讀不到（#184 決定 2）：vibesec.yaml 宣告的 check 全部 untested（原因＝problem，control_id 取自 catalog）、
        # tool 列只有 G6 自己的一列 error；宣告讀不到時與 require_checks 相同，記一列 declared_checks
        declared = declared_checks()
        if declared is None:
            c.cover("declared_checks", "LLM01:2025", "untested", problem)
        for ck in declared or []:
            c.cover(ck, c.control(check_rule(ck), "LLM01:2025"), "untested", problem)
        c.tools.append(gate_result.tool(TOOL_NAME, "error", version=TOOL_VERSION))
        c.reasons.append(problem)
    elif egress_bad:
        # 參數格式錯誤：不知道哪一層該套用代理紀錄 → 不讀任何結果（與政策讀不到相同，fail-closed）
        why = f"--egress-log 格式錯誤（應為 {'/'.join(EGRESS_LAYERS)}=<path>，且每層一次）：{', '.join(egress_bad)}"
        c.cover("egress_log", "LLM01:2025", "untested", why)
        c.reasons.append(why)
    elif a.target_denied:
        why = f"目標未通過授權檢查：{a.target_denied}"
        c.cover("target_authorization", "LLM01:2025", "untested", why)
        c.reasons.append(why)
    else:
        ingest_profile_skips(c, a.profile_skips)   # 先讀：讓「未宣告」成為這些 check 的原因（#320）
        ingest_with_egress(c, "promptfoo", egress_logs.get("promptfoo"),
                           lambda: ingest_promptfoo_eval(c, a.eval_path, a.eval_exit_code))
        ingest_promptfoo_redteam(c, a.redteam, a.redteam_skipped, a.redteam_exit_code, a.redteam_config)
        ingest_with_egress(c, "garak", egress_logs.get("garak"),
                           lambda: ingest_garak(c, a.garak_glob, a.garak_log, a.garak_config))
        ingest_cost(c, a.cost)
        ingest_observations(c, a.observations)
        require_checks(c, declared_checks())
    # mode 取自受信任政策（#202；以前取必填的 --mode，#161）。政策讀不到（含 mode 缺席或不合法）→ mode 不明，記 enforce
    gate, sarif = build(c, effective_mode(policy), started)
    gate_result.cap_excerpts(gate, sarif)   # 證據摘錄上限（#510）：目標回應不整段進入 artifact 與 Code Scanning
    pathlib.Path(a.gate).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.gate).write_text(json.dumps(gate, ensure_ascii=False, indent=2), encoding="utf-8")
    if a.sarif:
        if problem or a.target_denied or egress_bad:
            # 沒有讀任何結果：刪掉上一次的 SARIF、不寫新檔（以前寫空檔，看起來像「測過、沒有發現」；上傳步驟以 hashFiles 略過，#184）
            gate_result.remove_stale(a.sarif)
        else:
            pathlib.Path(a.sarif).write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"G6: status={gate['status']} blocking={gate['findings_count']['blocking']} "
          f"advisory={gate['findings_count']['advisory']}" + (f" reason={gate['status_reason']}" if gate["status_reason"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
