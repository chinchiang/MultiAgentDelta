#!/usr/bin/env python3
"""VibeSec 報告彙整（report aggregation，#318）：把閘門結果、工具 SARIF、審查發現與判定結果，確定性地轉成
findings.json、risk_register.json、vibesec.sarif、summary.md。不做判定（GLOSSARY.md「報告彙整」）。

用法（CI 以受信任樹的副本執行：python3 -I _trusted/scripts/build_reports.py …）：
  python3 scripts/build_reports.py --gate G3=reports/g3-gate.json --sarif G3:semgrep=semgrep.sarif \\
      [--g0-findings g0-findings.json] [--review-findings G4=g4-review-findings.json] [--verdict verdict.json] \\
      [--threat-model docs/threat-model.yaml] [--not-included-reason 文字] [--scope diff|full] --out-dir reports/
  政策例外依各閘門 JSON 的 scope 判定（#532）：每份工具 SARIF 用所屬閘門 JSON 的 scope；scope 缺漏或不合法 → diff（fail closed）。
  分不出閘門的規則（trivy:）只在該閘門與 DIFF_UNEXEMPT_GATES（G1、G2）都是 full 時才套用例外。--scope 只是後備：
  沒有提供 G1／G2 的 gate JSON 時，以它當作那個閘門的範圍（預設 diff）；不會放寬任何閘門 JSON 寫明的 scope。
  python3 scripts/build_reports.py selftest
  退出碼：四份檔案都寫出 → 0（即使有閘門 incomplete）；參數不合法、受信任的政策／目錄／schema 讀不到、發現不符合 finding schema（四份都不寫出）、寫檔失敗 → 2；
  不使用 1（不做判定；selftest 子命令失敗除外）。政策例外綁定受信任樹（與 sarif_gate 的命令列相同）。tier 與 gate JSON 的計數同源（#550）：閘門在 SARIF 的
  result.properties.policy_tier 宣告了 tier 就採用它（reconcile_tier），沒有宣告才以 sarif_gate.to_findings 重算。

公開入口（interface）：
  context(policy, *, project_root, scope) -> Context
      外層：讀受信任樹的目錄與政策脈絡（sarif_gate.load_context、cwe-map、CWE 目錄、啟用的閘門），綁定受驗樹的政策例外
      （diff、full 各一份）；scope 是 --scope 的後備範圍（見上）。
  build(inputs, ctx) -> {"findings": findings.json 的內容, ...}
      純函式：不讀檔、不碰 git、不取執行當下的時間（可重現：同一組輸入，輸出相同）。
      inputs：
        gates  {閘門: gate JSON}
        sarif  [{gate, tool, path, version, results, error, doc}]：results／error 是外層 sarif_gate.read_sarif 的結果，
               doc 是原始 SARIF（檔案缺席或無法解析時為 null），串接進 vibesec.sarif
        gate_problems        {閘門: 原因或原因清單}：參數指定的 gate JSON、G0 的發現、威脅模型或審查發現，檔案缺席或無法解析（外層填入）
        g0_findings          g0-findings.json（G0 的發現；沒有則省略）
        review_findings      g4_review gate --findings-out 的輸出（有效狀態的審查發現；沒有則省略）
        verdict              gate_verdict enforce --json-out 的輸出（risk_register 的 summary 照抄；沒有則省略）
        verdict_problem      參數指定了判定 JSON，但檔案缺席或無法解析（外層填入；summary.md 第 7 節寫明）
        threat_model         解析過的威脅模型（risk_register 的 threat_model_open_threats；沒有則省略）
        not_included_reason  沒有提供任何輸入的閘門的原因文字（--not-included-reason；預設 NOT_INCLUDED）
      回傳的 sarif 是 vibesec.sarif：各工具 SARIF 的 runs[] 原樣串接，依閘門與工具名稱排序，每個 run 的 properties
      加上 vibesec_gate；所有 run 都移除 snippet 與 contextRegion（位置的路徑與行列保留），祕密類 result 的 message
      改成固定文字（AGENTS.md 規則 7：祕密只留遮罩與指紋）。祕密類：G2 的 run 的每筆 result，以及其他 run 中對到
      vibesec.g2.*、gitleaks:* 或 cwe-map 中 gate: G2 規則的 result（例如 G3 semgrep 發出的 vibesec.g2.hardcoded-llm-key，#536），
      以及規則 tags 含寫死憑證類 CWE 的 result（與上傳前改寫原始 SARIF 的 sarif_redact.py 同一份判斷，#564）。
      相依套件類的發現（G1）：location.path 是清單檔加上套件錨點（#pkg:<套件>@<版本>，有漏洞識別碼時再接 ;vuln:<識別碼>），
      location.package／version、cve（限 CVE 目錄裡有的）、kev、kev_date 取自 result.properties（dependency_fields，#576）。
      發現 ID 相同的結果只輸出一筆；發現數與 gate JSON 的 findings_count 不一致的閘門記進 incomplete（count_mismatches）。
      回傳的 incomplete 是 {閘門: [原因…]}（依閘門排序）：報告層級的未完成原因，寫進 summary.md 的 INCOMPLETE 節。
      vibesec.yaml 中 enabled: true 的閘門每一個都要列出：參數指定的檔案缺席或無法解析、SARIF 缺席或無法解析、
      缺 gate JSON（無法決定 created_at，該閘門的 SARIF 發現不輸出），或完全沒有提供輸入，都不能略過（規則 2）。
"""
from __future__ import annotations
import argparse, dataclasses, json, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # python3 -I 時腳本目錄不在 sys.path
import sarif_redact  # noqa: E402  遮罩（snippet／contextRegion、祕密類 message）與上傳前的原始 SARIF 共用一份（#564）
import gate_result  # noqa: E402  每筆發現都由 gate_result.finding 產生（ID 與欄位檢查只有一份）
import sarif_gate  # noqa: E402  tier 與規則對應重用 to_findings，不另寫一份
import vibesec_policy  # noqa: E402  rule_gate、DIFF_UNEXEMPT_GATES：政策例外依閘門範圍判定（#532）
import review_risk  # noqa: E402  高風險分類（docs/09 §5）與 g4_review 共用一份（#423）
import priority  # noqa: E402  P0–P3 查表與 due_date（docs/10 §5，#347）
import review_domains  # noqa: E402  14 審查領域目錄與控制對照（#351）
from gate_verdict import _cell, _load_gates, finalize  # noqa: E402  Markdown 跳脫、gate JSON 的 schema 驗證與最終判定只有一份

ROOT = pathlib.Path(__file__).resolve().parent.parent
NOT_INCLUDED = "本次執行未納入"   # 沒有提供輸入的閘門的預設原因；nightly 等呼叫端以 --not-included-reason 指定（#350）
SECRET_GATES = ("G2",)                       # 這些閘門的 run：每筆 result 都當成祕密類（message 改固定文字）
SEVERITY_NOTE = "severity：SARIF 沒有文字型的嚴重度，填 null（數值型 security-severity 與 level 不換算，AGENTS.md 規則 4）"


@dataclasses.dataclass(frozen=True)
class Context:
    """build() 需要的政策與目錄（context() 建立）。"""
    pol: dict                 # sarif_gate.load_context：to_findings 的規則對應與 tier
    project_name: str | None  # vibesec.yaml 的 project.name（risk_register.json 的 project）
    projects: dict            # {scope: Policy.for_project(受驗樹, scope=scope)}：diff、full 各一份政策例外（ProjectPolicy，#532）
    scope: str                # --scope：沒有提供 G1／G2 的 gate JSON 時，那個閘門的後備範圍（#532）
    rules: dict               # cwe-map 的 rules（規則 → title、cwe、control_ids）
    cwes: frozenset           # CWE 目錄（config/catalogs/）
    cves: frozenset           # CVE 目錄（config/catalogs/cve-references.yaml）
    mode: str | None
    risk_tier: str | None
    enabled_gates: tuple      # vibesec.yaml 中 enabled: true 的閘門 ID
    rule_controls: dict | None   # review_risk.rule_controls()：規則 → control_ids；None ＝ cwe-map 讀不到（高風險判斷從嚴）
    min_families: int         # vibesec.yaml review.min_families_for_high_risk（AGENTS.md 規則 6）
    sla_days: dict | None = None      # vibesec.yaml scoring.priority_sla_days（priority.sla_days）；None ＝ 讀不到，不套預設值
    sla_problem: str | None = None    # 讀不到的原因（summary.md 第 4 節與每筆發現的 notes，#347）
    review_domains: tuple = ()        # config/catalogs/review-domains.yaml 的 14 個審查領域（#351）
    control_domains: dict = dataclasses.field(default_factory=dict)   # {control_id: [domain_id, ...]}
    domain_exempt_reasons: dict = dataclasses.field(default_factory=dict)   # {exempt_control_id: reason}
    project_root: pathlib.Path | None = None   # 受驗樹根目錄（供計算程式內容指紋，#540）


def context(policy, *, project_root: pathlib.Path, scope: str) -> Context:
    """policy：vibesec_policy.load_policy 的結果（受信任樹）；project_root：受驗樹（政策例外）；scope：diff／full（後備範圍）。"""
    if scope not in sarif_gate.SCOPES:
        raise ValueError(f"scope 不合法：{scope!r}")
    rules = (sarif_gate._yaml(ROOT / "config/catalogs/cwe-map.yaml").get("rules") or {})
    cfg = sarif_gate._yaml(pathlib.Path(policy.root) / "vibesec.yaml")
    sla, sla_problem = priority.sla_days(cfg)   # 受信任樹的 scoring.priority_sla_days（#347）
    doms = tuple(review_domains.load_domains(ROOT))
    cdoms, cexempt = review_domains.load_control_domains(ROOT)
    return Context(pol=sarif_gate.load_context(policy),
                   project_name=(((cfg or {}).get("project") or {}).get("name") or None),
                   projects={s: policy.for_project(project_root, scope=s) for s in sarif_gate.SCOPES}, scope=scope,
                   rules=rules, cwes=frozenset(gate_result.known_cwes()), cves=frozenset(gate_result.known_cves()), mode=policy.mode, risk_tier=policy.risk_tier,
                   enabled_gates=tuple(enabled_gates(cfg)), rule_controls=review_risk.rule_controls(),
                   min_families=int(((cfg or {}).get("review") or {}).get("min_families_for_high_risk") or 2),
                   sla_days=sla, sla_problem=sla_problem,
                   review_domains=doms, control_domains=cdoms, domain_exempt_reasons=cexempt,
                   project_root=project_root)


def enabled_gates(cfg: dict) -> list[str]:
    """vibesec.yaml 的 gates.g<N>_<名稱>.enabled 為 true 的閘門 ID（G<N>），依編號排序。"""
    out = []
    for key, meta in ((cfg or {}).get("gates") or {}).items():
        m = re.match(r"^g(\d)_", str(key))
        if m and isinstance(meta, dict) and meta.get("enabled") is True:
            out.append(f"G{m.group(1)}")
    return sorted(set(out))


def _start_line(r: dict) -> int | None:
    for loc in r.get("locations") or []:
        line = (((loc or {}).get("physicalLocation") or {}).get("region") or {}).get("startLine")
        if isinstance(line, int) and not isinstance(line, bool) and line >= 1:
            return line
    return None


REVIEW_TOOL = "vibesec-g4-review"


def _append_notes(*parts) -> str | None:
    """notes 以「；」串接，略過空值（附加 notes 的寫法只有一份）。"""
    return "；".join(x for x in parts if x) or None


FINDING_ID = re.compile(r"^VS-\d{8}-[0-9a-f]{8}$")   # AGENTS.md「Finding ID」
_is_int = lambda v: isinstance(v, int) and not isinstance(v, bool)
_str_or_none = lambda v: v is None or isinstance(v, str)
G0_ENTRY = {"rule_id": lambda v: isinstance(v, str) and v, "policy_tier": lambda v: isinstance(v, str)}
REVIEW_ENTRY = {"id": lambda v: isinstance(v, str) and FINDING_ID.match(v), "rule_id": lambda v: isinstance(v, str) and v,
                "title": lambda v: isinstance(v, str), "evidence_grade": lambda v: isinstance(v, str),
                "policy_tier": lambda v: isinstance(v, str), "validation_status": lambda v: isinstance(v, str),
                "opinions": lambda v: isinstance(v, list) and all(isinstance(o, dict) for o in v),
                "requires_human": lambda v: isinstance(v, bool), "ruling_ref": _str_or_none,
                "incident_confirmed": lambda v: v is None or isinstance(v, bool)}


def _entries(doc: dict, label: str, shape: dict, reject) -> list[dict]:
    """選填輸入（g0-findings、審查發現）的 findings[]：JSON 語法正確、但形狀不對的那一筆不輸出，reject 讓所屬閘門
    incomplete（不崩潰，退出碼仍為 0；#318 code review）。findings 不是清單 → 整份不採用。"""
    items = doc.get("findings")
    if items is None:
        return []
    if not isinstance(items, list):
        reject(f"{label}：findings 不是清單，發現不輸出")
        return []
    out = []
    for i, f in enumerate(items, 1):
        bad = sorted(k for k, ok in shape.items() if not isinstance(f, dict) or not ok(f.get(k)))
        if bad:
            reject(f"{label}第 {i} 筆的欄位缺席或不合法（{'、'.join(bad)}），發現不輸出")
        else:
            out.append(f)
    return out


def verdict_problem(v) -> str | None:
    """判定 JSON（gate_verdict enforce --json-out）的形狀：不合格 → 原因（比照讀不到，第 7 節寫明，不照抄）。"""
    def bad():
        if not isinstance(v, dict) or not isinstance(v.get("gates"), list):
            return "gates 不是清單"
        for i, r in enumerate(v["gates"]):
            if not (isinstance(r, dict) and isinstance(r.get("gate"), str) and re.match(r"^G[0-6]$", r["gate"])
                    and isinstance(r.get("status"), str) and _str_or_none(r.get("status_reason"))
                    and all(r.get(k) is None or _is_int(r[k]) for k in ("blocking", "advisory"))):
                return f"gates[{i}] 的欄位缺席或不合法"
        if not _is_int(v.get("exit_code")) or not _str_or_none(v.get("reason")):
            return "exit_code 或 reason 不合法"
        h = v.get("hypothetical")
        if h is not None and not (isinstance(h, dict) and _is_int(h.get("exit_code")) and _str_or_none(h.get("reason"))):
            return "hypothetical 不合法"
        return None
    why = bad()
    return f"判定 JSON 格式不符：{why}" if why else None


def _finding_or_reject(label: str, reject, **fields) -> dict | None:
    """gate_result.finding 拒絕的發現（ValueError：ID 不在目錄、列舉值不合法、#349 的欄位不一致）不輸出：
    reject(說明) 讓所屬閘門記 incomplete，原因點名是哪一筆並照抄錯誤訊息；同一個閘門的其他發現照常（#318 的補充留言第 1 點）。"""
    try:
        return gate_result.finding(**fields)
    except ValueError as e:
        reject(f"{label} 的欄位不合法，發現不輸出：{e}")
        return None


def _where(rule_id: str, loc: dict) -> str:
    path, line = loc.get("path"), loc.get("start_line")
    return f"{rule_id}（{path or '—'}{f':{line}' if line else ''}）"
G0_TOOL = "vibesec-g0"


def g0_path(threat_model: str | None, f: dict) -> str | None:
    """G0 發現的 location.path：威脅模型檔加上錨點（#agent:<id>，沒有 agent 時 #threat:<id>）。同一條規則會對不同 agent、
    威脅各產生一筆，發現 ID 的公式只看規則、路徑、行號與 commit，沒有錨點就會撞成同一個 ID 而被合併（#318 的 G0 錨點決定）。"""
    if not threat_model:
        return None
    if f.get("agent"):
        return f"{threat_model}#agent:{f['agent']}"
    if f.get("threat"):
        return f"{threat_model}#threat:{f['threat']}"
    return threat_model


def _g0_findings(doc: dict, gate: dict, ctx: "Context", reject) -> list[dict]:
    """g0-findings.json → Finding（#318 第六切片的決定 2）：tier 與 control_id 照 G0 給的（G0 已依政策分類），
    title、cwe 查 cwe-map；E1（對威脅模型宣告的靜態分析）；created_at 與 commit 取 G0 gate JSON；notes 是 G0 的 reason。"""
    tm = doc.get("threat_model")
    out = []
    for f in _entries(doc, "g0-findings ", G0_ENTRY, reject):
        meta = ctx.rules.get(f["rule_id"]) or {}
        notes = ([f"agent：{f['agent']}"] if f.get("agent") else []) + ([f["reason"]] if f.get("reason") else [])
        loc = {"kind": "architecture", "path": g0_path(tm, f), "start_line": None}
        out.append(_finding_or_reject(
            _where(f["rule_id"], loc), reject,
            gate="G0", rule_id=f["rule_id"], title=meta.get("title") or f["rule_id"], evidence_grade="E1",
            policy_tier=f["policy_tier"], sources={"tool": G0_TOOL, "tool_version": None}, location=loc,
            commit=gate.get("commit"), created_at=gate["finished_at"], cwe=meta.get("cwe"), control_id=f.get("control_id"),
            evidence_refs=[{"kind": "tool_output", "ref": tm}] if tm else [], notes=_append_notes(*notes),
            exception=f.get("exception")))
    return [f for f in out if f is not None]


def _control_fields(meta: dict) -> tuple[str | None, list[str]]:
    """control_id 只能放一個：取 cwe-map control_ids 的第一個，有多個時 notes 列出全部（#318 brief）。"""
    controls = list(meta.get("control_ids") or [])
    return (controls[0] if controls else None), (["control_ids：" + "、".join(controls)] if len(controls) > 1 else [])


def _review_findings(doc: dict, gate: dict, ctx: "Context", reject) -> list[dict]:
    """G4 審查發現（有效狀態）→ Finding。有效狀態（tier、驗證狀態、requires_human、裁決）照抄，不重新評估紀錄。"""
    out = []
    for f in _entries(doc, "審查發現", REVIEW_ENTRY, reject):
        meta = ctx.rules.get(f["rule_id"]) or {}
        control_id, notes = _control_fields(meta)
        review = {"opinions": f["opinions"], "requires_human": f["requires_human"], "ruling_ref": f["ruling_ref"]}
        if f.get("incident_confirmed") is True:
            review["incident_confirmed"] = True
        finding = _finding_or_reject(
            f"{f['id']}（{f['rule_id']}）", reject,
            gate="G4", rule_id=f["rule_id"], title=f["title"], evidence_grade=f["evidence_grade"],
            policy_tier=f["policy_tier"], validation_status=f["validation_status"],
            sources={"tool": REVIEW_TOOL, "tool_version": None},
            location={"kind": "architecture", "path": None, "start_line": None},
            commit=gate.get("commit"), created_at=gate["finished_at"], cwe=meta.get("cwe"), control_id=control_id,
            evidence_refs=[{"kind": "model_review", "ref": doc["record"]}] if doc.get("record") else [],
            review=review,
            notes=_append_notes(f.get("notes"), *notes))
        if finding is None:
            continue
        # 唯一的例外：發現 ID 沿用審查紀錄的 ID，不由 gate_result 重算。人工裁決（rulings/）以這個 ID 指向發現，
        # 重算的 ID 不會相同（#318 第六切片的決定 3）
        finding["id"] = f["id"]
        out.append(finding)
    return out


def family_violations(findings: list[dict], ctx: "Context") -> list[tuple[str, str, str]]:
    """#423：帶 review.opinions 的高風險發現，family 數小於 min_families 而沒有人工裁決（ruling_ref）時，
    requires_human 必須為 true、validation_status 必須是 pending（AGENTS.md 規則 6：不多數決、分歧交人工）。
    回傳 [(閘門, 發現 ID, 違規說明)]；違規不刪發現，只讓閘門 incomplete（#318 的決定 c），並列進 summary.md 的需人工裁決節。"""
    out: list[tuple[str, str, str]] = []
    for f in findings:
        review = f.get("review") or {}
        opinions = review.get("opinions") or []
        if not opinions or review.get("ruling_ref"):
            continue
        risk = review_risk.high_risk_reason(f["rule_id"], f["policy_tier"], ctx.rule_controls)
        families = {o.get("family") for o in opinions}
        if risk is None or len(families) >= ctx.min_families:
            continue
        if review.get("requires_human") is not True or f["validation_status"] != "pending":
            out.append((f["gate"], f["id"],
                f"{f['id']}：高風險（{risk}）只有 {len(families)} 個 family（需 ≥ {ctx.min_families}），沒有人工裁決時"
                f"requires_human 必須為 true、validation_status 必須是 pending（AGENTS.md 規則 6）"))
    return out


def _rules_by_id(doc) -> dict[str, dict]:
    """原始 SARIF 中每個 run 的 tool.driver.rules，依 rule id 索引（給 properties 查嚴重度與 CWE 標籤用）。"""
    out: dict[str, dict] = {}
    runs = doc.get("runs") if isinstance(doc, dict) else None
    for run in runs if isinstance(runs, list) else []:
        rules = (((run or {}).get("tool") or {}).get("driver") or {}).get("rules") if isinstance(run, dict) else None
        for rule in rules if isinstance(rules, list) else []:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                out.setdefault(rule["id"], rule)
    return out


def _props(*objs) -> list[dict]:
    return [o["properties"] for o in objs if isinstance(o, dict) and isinstance(o.get("properties"), dict)]


def _severity(result: dict, rule: dict | None) -> str | None:
    """result 或 rule 的 properties.severity：只接受文字、而且是 schema 的列舉值（大小寫不同也不換算）；result 優先。
    數值型的 security-severity 與 SARIF 的 level 都不換算（AGENTS.md 規則 4）。"""
    for props in _props(result, rule):
        sev = props.get("severity")
        if isinstance(sev, str) and sev in gate_result.SEVERITIES:
            return sev
    return None


# location.kind（harness 規格、docs/10）：依閘門決定，同一閘門裡掃設定檔的工具另外指定。同一個工具在不同閘門可能不同
# （G1 的 trivy 掃相依套件、G3 的 trivy 掃設定檔），所以鍵是（閘門, 工具）
KIND_BY_GATE = {"G1": "dependency", "G5": "http", "G6": "prompt"}
KIND_BY_TOOL = {("G3", "checkov"): "config", ("G3", "trivy"): "config"}


# evidence_grade（#318 第六切片的決定、#403、#519）：程式不自動升級，只依來源決定（docs/10 §1）。
# - G5 的 api-probes：實際請求與回應以決定性條件直接證明影響成立（B 的 token 讀到 A 的資料）→ E3（可重現的自動實證）；
#   ZAP 是掃描器的啟發式告警 → E1。
# - G6 依 SARIF 結果的 properties.source（g6_gate.Collector.finding 寫入）區分判定來源（#519、#445）：
#   副作用查核（g6-observe-side-effect）透過一般讀取介面觀察到資源實際被刪除 → E3（可重現的外部實證）；
#   決定性斷言與量測（promptfoo eval 的 tests.yaml 斷言、garak 的 detector、成本探針、純自報的工具事件遙測 g6-observe）
#   只證明輸出、用量或目標自報 → E2；promptfoo redteam 由 LLM 評分器判定，相當於單一模型的意見 → E1
#   （模型判斷不轉成證據等級，AGENTS.md 規則 5）。來源不明 → E1（不推高）。
# - 其他 E1。
GRADE_BY_TOOL = {("G5", "vibesec-g5-api-probes"): "E3"}
GRADE_BY_SOURCE = {"G6": {"promptfoo-eval": "E2", "garak": "E2", "g6-cost-probe": "E2", "g6-observe": "E2",
                          "g6-observe-side-effect": "E3", "promptfoo-redteam": "E1"}}


def evidence_grade(gate: str, tool: str, source: object = None) -> str:
    """source：SARIF 結果的 properties.source（只有 G6 用到）。"""
    return GRADE_BY_TOOL.get((gate, tool)) or (GRADE_BY_SOURCE.get(gate) or {}).get(source) or "E1"


def location_kind(gate: str, tool: str) -> str:
    return KIND_BY_TOOL.get((gate, tool)) or KIND_BY_GATE.get(gate) or "code"


CWE_TAG = re.compile(r"\bCWE-\d+\b")


def _tool_cwe(result: dict, rule: dict | None, known: set[str]) -> tuple[str | None, str]:
    """規則不在 cwe-map 時，用工具自帶的 CWE 標籤（properties.tags 或 properties.cwe；result 優先）；必須能在 CWE 目錄
    查到，否則填 null（AGENTS.md 規則 3：ID 只能查目錄）。回傳 (cwe, 寫進 notes 的說明)。"""
    found: list[str] = []
    for props in _props(result, rule):
        values = props.get("tags") if isinstance(props.get("tags"), list) else []
        cwe = props.get("cwe")
        values = values + (cwe if isinstance(cwe, list) else [cwe])
        for v in values:
            if isinstance(v, str):
                found += [m for m in CWE_TAG.findall(v) if m not in found]
    usable = [c for c in found if c in known]
    if usable:
        return usable[0], "cwe：規則不在 cwe-map，取自工具自帶的 CWE 標籤" + (f"（全部：{'、'.join(usable)}）" if len(usable) > 1 else "")
    if found:
        return None, f"cwe：規則不在 cwe-map，工具自帶的 {'、'.join(found)} 不在 config/catalogs/ 的 CWE 目錄，填 null（AGENTS.md 規則 3）"
    return None, "cwe：規則不在 cwe-map，工具也沒有 CWE 標籤，填 null"


CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")   # schemas/finding.schema.json 的 cve


def _text(v) -> str | None:
    return v.strip() if isinstance(v, str) and v.strip() else None


def dependency_fields(result: dict, known_cves) -> dict:
    """相依套件類（location.kind 為 dependency）的結果：從 result.properties 取出套件、版本、漏洞與 KEV（#576）。
    回傳 {"anchor", "package", "version", "cve", "kev", "kev_date", "notes"}；properties 沒有套件 → anchor 為 None。

    anchor 接在 location.path 後面，用途與 G0 的 #agent:／#threat: 相同（g0_path）：這類結果只有清單檔的路徑、沒有行號，
    發現 ID 的公式只看規則、路徑、行號與 commit，同一個清單檔上同一條規則的多筆發現（不同套件、不同 CVE）會撞成
    同一個 ID 而被合併。格式：#pkg:<套件>@<版本>，有漏洞識別碼時再接 ;vuln:<識別碼>；只有 purl 時直接用 purl（本身以 pkg: 開頭）。
    cve 只放 CVE 目錄裡有的 ID（AGENTS.md 規則 3）；工具回報、目錄裡沒有的寫進 notes。KEV 與日期分欄照抄（規則 4）。"""
    props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    package, version, purl = _text(props.get("package")), _text(props.get("version")), _text(props.get("purl"))
    reported = [c for c in [props.get("cve"), *(props.get("cves") if isinstance(props.get("cves"), list) else [])]
                if isinstance(c, str) and CVE_ID.match(c)]
    reported = list(dict.fromkeys(reported))
    vuln = _text(props.get("cve")) or _text(props.get("vuln_id"))
    anchor = None
    if package:
        anchor = f"#pkg:{package}" + (f"@{version}" if version else "")
    elif purl:
        anchor = "#" + (purl if purl.startswith("pkg:") else f"pkg:{purl}")
    if anchor and vuln:
        anchor += f";vuln:{vuln}"
    usable = [c for c in reported if c in known_cves]
    notes = []
    if reported and not usable:
        notes.append(f"cve：工具回報的 {'、'.join(reported)} 不在 config/catalogs/ 的 CVE 目錄，填 null（AGENTS.md 規則 3）")
    elif len(reported) > 1:
        notes.append("cve：工具回報 " + "、".join(reported) + "，取目錄裡有的第一個")
    kev = props.get("kev") if isinstance(props.get("kev"), bool) else None
    kev_date = None
    if kev and isinstance(props.get("kev_date"), str):
        try:
            import datetime
            kev_date = datetime.date.fromisoformat(props["kev_date"]).isoformat()
        except ValueError:
            notes.append(f"kev_date：工具回報的 {props['kev_date']!r} 不是日期，填 null")
    cve = usable[0] if usable else None
    # #349 的欄位一致性：kev 有值就要有 kev_date（false 是查詢日）與 cve。湊不齊時 kev、kev_date 填 null，工具回報的值寫進 notes，
    # 發現照常輸出（不因此拒絕整筆發現、讓閘門 incomplete；KEV 命中與否仍由 rule_id 與 policy_tier 表達）
    if kev is not None and (kev_date is None or cve is None):
        why = "沒有 cve（不在 CVE 目錄）" if cve is None else ("沒有收錄日" if kev else "沒有查詢日")
        notes.append(f"kev：工具回報 {str(kev).lower()}，但{why}，kev 與 kev_date 填 null（#349）")
        kev, kev_date = None, None
    return {"anchor": anchor, "package": package, "version": version if package else None, "cve": cve,
            "kev": kev, "kev_date": kev_date, "notes": notes}


TIERS = ("blocking", "advisory")


def declared_tier(result: dict) -> str | None:
    """閘門寫進 SARIF result.properties.policy_tier 的 tier（G1 的 slopcheck／KEV／SBOM 等由 vibesec 產生的 SARIF）；沒有或不合法 → None。"""
    props = result.get("properties")
    tier = props.get("policy_tier") if isinstance(props, dict) else None
    return tier if tier in TIERS else None


def reconcile_tier(computed: dict, declared: str | None) -> tuple[str, dict | None, str | None]:
    """findings.json 的 tier 與閘門計數同源（#550）→ (tier, exception, note)。
    閘門在 SARIF 宣告了 tier → 採用宣告值（閘門的 findings_count 就是依它算的）：G1 允許清單降為 advisory 的發現不會在報告
    變回 blocking；g1_kev／g1_sbom 不套用例外的 blocking 也不會在報告被例外降為 advisory。與 to_findings 重算的值不同時
    notes 寫明兩者；重算時命中的政策例外只在最後是 advisory 時帶入。沒有宣告（gitleaks、semgrep 等外部工具）→ 照 to_findings。"""
    tier, exc = computed["policy_tier"], computed.get("exception")
    if declared is None or declared == tier:
        return tier, exc, None
    note = f"policy_tier 採閘門宣告的 {declared}（與閘門計數同源）；報告彙整依政策重算為 {tier}"
    return declared, (exc if declared == "advisory" else None), note


def gate_scope(gates: dict, gate: str, fallback: str) -> str:
    """政策例外用的範圍（#532）：有這個閘門的 gate JSON → 它的 scope，缺漏或不合法 → diff（AGENTS.md 規則 2，fail closed）；
    沒有提供 gate JSON → fallback（--scope）。"""
    if gate not in gates:
        return fallback
    scope = (gates.get(gate) or {}).get("scope")
    return scope if scope in sarif_gate.SCOPES else "diff"


class _GateScopedPolicy:
    """一份工具 SARIF 的政策例外（#532）：有閘門的規則用所屬閘門 JSON 的範圍；分不出閘門的規則（rule_gate 為 None，
    例如 trivy:）可能屬於任一 DIFF_UNEXEMPT_GATES，只在本閘門與那些閘門都是 full 時才用 full（fail closed）。"""
    def __init__(self, gated, ungated):
        self._gated, self._ungated = gated, ungated

    def classify(self, rule_id, path, *args, **kwargs):
        pp = self._ungated if vibesec_policy.rule_gate(rule_id) is None else self._gated
        return pp.classify(rule_id, path, *args, **kwargs)


def entry_policy(entry_gate: str, gates: dict, ctx: Context) -> _GateScopedPolicy:
    scope = gate_scope(gates, entry_gate, ctx.scope)
    ungated = "full" if scope == "full" and all(gate_scope(gates, g, ctx.scope) == "full"
                                                for g in vibesec_policy.DIFF_UNEXEMPT_GATES) else "diff"
    return _GateScopedPolicy(ctx.projects[scope], ctx.projects[ungated])


def _sarif_findings(entry: dict, gate: dict, ctx: Context, reject, gates: dict) -> list[dict]:
    out = []
    project = entry_policy(entry["gate"], gates, ctx)   # gates[entry["gate"]] 就是 gate
    rules = _rules_by_id(entry.get("doc"))
    kind = location_kind(entry["gate"], entry["tool"])
    for r in entry.get("results") or []:
        line = _start_line(r)
        dep = dependency_fields(r, ctx.cves) if kind == "dependency" else None
        tool_rule = rules.get(r.get("_rule_id") or r.get("ruleId"))   # _rule_id：read_sarif 解析的工具規則 ID（含 ruleIndex，#584）
        severity = _severity(r, tool_rule)
        for f in sarif_gate.to_findings(entry["tool"], [r], ctx.pol, project):
            meta = ctx.rules.get(f["rule_id"]) or {}
            control_id, control_notes = _control_fields(meta)
            tier, exception, tier_note = reconcile_tier(f, declared_tier(r))
            notes = [] if severity else [SEVERITY_NOTE]
            if tier_note:
                notes.append(tier_note)
            cwe = meta.get("cwe")
            if not meta:
                cwe, why = _tool_cwe(r, tool_rule, ctx.cwes)
                notes.append(why)
            notes += control_notes
            loc = {"kind": kind, "path": f["location"] or None, "start_line": line}
            extra = {}
            if dep and dep["anchor"]:   # 政策例外已在 to_findings 以清單檔的路徑比對過；錨點只加在發現的 location.path
                loc["path"] = (loc["path"] or "") + dep["anchor"]
                if dep["package"]:
                    loc.update(package=dep["package"], version=dep["version"])
            if dep:
                notes += dep["notes"]
                extra = {"cve": dep["cve"], "kev": dep["kev"], "kev_date": dep["kev_date"]}
            out.append(_finding_or_reject(
                _where(f["rule_id"], loc), reject,
                gate=entry["gate"], rule_id=f["rule_id"], title=meta.get("title") or f["rule_id"],
                evidence_grade=evidence_grade(entry["gate"], entry["tool"], (r.get("properties") or {}).get("source")),
                policy_tier=tier, sources={"tool": entry["tool"], "tool_version": entry.get("version")},
                location=loc,
                commit=gate.get("commit"), created_at=gate["finished_at"], cwe=cwe, severity=severity,
                control_id=control_id,
                evidence_refs=[{"kind": "tool_output", "ref": entry["path"]}], notes="；".join(notes) or None,
                exception=exception, content_root=ctx.project_root, **extra))   # 命中的政策例外（只把 blocking 降為 advisory，發現保留）原樣帶入
    return [f for f in out if f is not None]


def needs_redaction(rule_ids, ctx: Context) -> bool:
    """是否有祕密類規則：vibesec.g2.*、gitleaks:*（sarif_redact.prefixed_rule），或 cwe-map 中 gate: G2 的規則（#536）。
    rule_ids 是 sarif_gate.result_rule_ids 的結果。（名稱不含 secret：CodeQL 會把這類函式的回傳值當成敏感資料，#208）"""
    return any(sarif_redact.prefixed_rule(rid) or (ctx.rules.get(rid) or {}).get("gate") == "G2" for rid in rule_ids)


def _redacted_run(run: dict, tool: str, whole_run_secret: bool, ctx: Context) -> dict:
    """sarif_redact.redact_run：移除所有 snippet／contextRegion（不論規則）；祕密類 result 的 message 改成「<ruleId>（原文已移除…）」。
    祕密類：whole_run_secret（G2 的 run：每筆都是，#318 code review）、原始 SARIF 就認得出的（sarif_redact.raw_result_flagged，
    與上傳前的改寫一致），或對到的規則（與 findings 同一份 result_rule_ids）是祕密類。回傳新物件，不改輸入。"""
    def flagged(result: dict, rules: list[dict]) -> bool:
        return whole_run_secret or sarif_redact.raw_result_flagged(result, rules) or needs_redaction(
            sarif_gate.result_rule_ids(tool, result, ctx.pol, sarif_gate.declared_rule_id(result, rules), rules), ctx)
    return sarif_redact.redact_run(run, flagged)


def merged_sarif(entries: list[dict], ctx: Context) -> dict:
    """vibesec.sarif：見模組說明。read_sarif 拒絕的（results 為 None）或沒有原始 SARIF 的輸入不串接。"""
    runs = []
    for entry in sorted(entries, key=lambda e: (e["gate"], e["tool"])):
        doc = entry.get("doc")
        if not isinstance(doc, dict) or entry.get("results") is None:   # read_sarif 拒絕的 SARIF 不串接（閘門已記 incomplete）
            continue
        for run in doc.get("runs") or []:
            if not isinstance(run, dict):
                continue
            run = _redacted_run(run, entry["tool"], entry["gate"] in SECRET_GATES, ctx)
            props = run.get("properties") if isinstance(run.get("properties"), dict) else {}
            run["properties"] = {**props, "vibesec_gate": entry["gate"]}
            runs.append(run)
    return {"$schema": gate_result.SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def _sort_key(f: dict) -> tuple:
    loc = f.get("location") or {}
    src = f.get("sources") or {}
    return (f["gate"], f["rule_id"], loc.get("path") or "", loc.get("start_line") or 0,
            src.get("tool") or "", src.get("tool_version") or "")


def _ordered_unique(findings: list[dict], merged: dict | None = None) -> list[dict]:
    """依閘門、rule_id、path、start_line 排序（工具名稱與版本只用來讓結果確定）；發現 ID 重複時只留排序最前面的一筆，
    其他來源的工具與版本寫進 notes。tier 取最嚴：升為 blocking 時拿掉 exception（例外只把 blocking 降為 advisory）。
    注意：ID 相同 ＝ 規則、路徑、行號相同，而 tier 只由規則與路徑決定（project.classify），所以重複的發現 tier 目前一定相同；
    取最嚴是防禦性的寫法，以免日後 tier 的來源改變時悄悄取到較寬的那筆。
    merged（選填）：記下每個重複的發現 ID 原本有幾筆（{ID: 筆數}，只記 2 筆以上的），給 count_mismatches 寫明（#576）。"""
    kept: dict[str, dict] = {}
    others: dict[str, list[str]] = {}
    for f in sorted(findings, key=_sort_key):
        first = kept.get(f["id"])
        if first is None:
            kept[f["id"]] = f
            continue
        if merged is not None:
            merged[f["id"]] = merged.get(f["id"], 1) + 1
        label = lambda x: " ".join(v for v in ((x.get("sources") or {}).get("tool"), (x.get("sources") or {}).get("tool_version")) if v)
        srcs = others.setdefault(f["id"], [])
        if label(f) != label(first) and label(f) not in srcs:   # 同一個工具回報兩次不是「其他來源」
            srcs.append(label(f))
        if f["policy_tier"] == "blocking" and first["policy_tier"] != "blocking":
            first["policy_tier"] = "blocking"
            first.pop("exception", None)
    for fid, srcs in others.items():
        if not srcs:
            continue
        f = kept[fid]
        f["notes"] = _append_notes(f.get("notes"), "其他來源：" + "、".join(srcs))
    return list(kept.values())


def count_mismatches(findings: list[dict], gates: dict, merged: dict) -> dict[str, str]:
    """findings.json 的發現數與 gate JSON 的 findings_count 不一致的閘門 → 說明（#576）。只比有 gate JSON 的閘門。
    比的是總數（blocking＋advisory）：tier 在兩邊可以不同（例如報告彙整是 diff 範圍、閘門是 full，政策例外的套用不同）。
    被 refute 的審查發現不算（g4_review 的閘門計數也不含）。不一致不一定是錯：不同工具在同一個位置命中同一條規則本來就
    合併成一筆；閘門計了、卻沒有交給彙整的來源也會不一致。兩種都寫明，讓讀報告的人知道 findings.json 不等於閘門的計數。
    merged 是 _ordered_unique 記下的 {發現 ID: 合併前的筆數}。"""
    out = {}
    for g in sorted(gates):
        fc = gates[g].get("findings_count") if isinstance(gates[g].get("findings_count"), dict) else {}
        blocking, advisory = fc.get("blocking"), fc.get("advisory")
        if not (_is_int(blocking) and _is_int(advisory)):
            continue
        mine = [f for f in findings if f["gate"] == g and f.get("validation_status") != "refuted"]
        if len(mine) == blocking + advisory:
            continue
        why = (f"發現數與 gate JSON 的計數不一致：findings.json 有 {len(mine)} 筆（不含被 refute 的），"
               f"gate JSON 計 {blocking + advisory} 筆（blocking {blocking}、advisory {advisory}）")
        dup = [(f["id"], merged[f["id"]]) for f in findings if f["gate"] == g and f["id"] in merged]
        if dup:
            why += ("；其中發現 ID 相同（規則、路徑、行號相同）而合併成一筆的："
                    + "、".join(f"{fid}（{n} 筆 → 1 筆）" for fid, n in dup))
        out[g] = why
    return out


REGISTER_KINDS = ("architecture", "prompt")   # 風險登錄收的發現：沒有程式位置、要人追蹤的架構與 prompt 類
REGISTER_FIELDS = ("finding_id", "gate", "control_id", "title", "policy_tier", "priority", "severity", "evidence_grade",
                   "validation_status", "owner", "due_date", "retest_result")


def _summary(verdict: dict | None) -> dict:
    """照抄判定 JSON（不自行判定）：blocking／advisory 是各閘門計數的加總（計數為 null 的閘門不加，它一定列在
    incomplete_gates）；沒有判定 JSON → 三個值都是 null。"""
    if verdict is None:
        return {"blocking": None, "advisory": None, "incomplete_gates": None}
    rows = verdict.get("gates") or []
    total = lambda k: sum(r[k] for r in rows if isinstance(r.get(k), int))
    return {"blocking": total("blocking"), "advisory": total("advisory"),
            "incomplete_gates": [r["gate"] for r in rows if r.get("status") == "incomplete"]}


def _open_threats(threat_model: dict | None) -> list[dict] | None:
    """威脅模型中 status: open 的威脅；沒有提供威脅模型 → null（沒有資料），與空清單（沒有 open threat）分開。"""
    if threat_model is None:
        return None
    return [{k: t.get(k) for k in ("id", "category", "gate", "status")}
            for t in threat_model.get("threats") or [] if isinstance(t, dict) and t.get("status") == "open"]


def risk_register(findings_doc: dict, inputs: dict, ctx: Context) -> dict:
    """risk_register.json：形狀照 docs/templates/risk-register.example.json，另加 threat_model_open_threats（docs/10 §8）。"""
    entries = []
    for f in findings_doc["findings"]:
        if (f.get("location") or {}).get("kind") not in REGISTER_KINDS:
            continue
        e = {k: f.get("id" if k == "finding_id" else k) for k in REGISTER_FIELDS}
        if f.get("notes"):
            e["note"] = f["notes"]
        entries.append(e)
    return {"generated_at": findings_doc["generated_at"], "project": ctx.project_name, "mode": ctx.mode,
            "risk_tier": ctx.risk_tier, "commit": findings_doc["commit"], "summary": _summary(inputs.get("verdict")),
            "entries": entries, "threat_model_open_threats": _open_threats(inputs.get("threat_model"))}


NONE = "—"
COVERED = ("pass", "fail")
COUNTED = ("pass", "fail", "pending", "untested")   # 覆蓋率的分母（not_applicable 不算）


def _coverage(gate: dict | None) -> str:
    """(pass+fail)/(pass+fail+pending+untested)：只寫分數，不換算百分比；沒有 gate JSON → —。"""
    if gate is None:
        return NONE
    states = [c.get("state") for c in gate.get("coverage") or []]
    return f"{sum(s in COVERED for s in states)}/{sum(s in COUNTED for s in states)}"


def _tools(gate: dict | None) -> str:
    out = []
    for t in (gate or {}).get("tools") or []:
        label = " ".join(str(x) for x in (t.get("name"), t.get("version")) if x)
        out.append(label if t.get("state") == "ran" else f"{label}（{t.get('state')}）")
    return _cell("、".join(out)) if out else NONE


def _matrix(gate_ids: list[str], gates: dict, verdict: dict | None) -> list[str]:
    """Status／Blocking／Advisory 照抄判定 JSON（沒有判定 → —）；Scope／Tools／Coverage 取 gate JSON。
    沒有 gate JSON、判定也沒有列（或沒有判定 JSON）的閘門：Status 寫 incomplete。"""
    rows = {r.get("gate"): r for r in (verdict or {}).get("gates") or []}
    dash = lambda v: NONE if v is None else _cell(v)
    out = ["| Gate | Status | Scope | Tools | Blocking | Advisory | Coverage |", "|---|---|---|---|---|---|---|"]
    for g in gate_ids:
        gate, row = gates.get(g), rows.get(g)
        if row is None:   # 沒有可照抄的判定：沒有任何輸入的閘門寫 incomplete（不是判定，是缺輸入的事實），否則 —
            status, blocking, advisory = ("incomplete" if gate is None else NONE), NONE, NONE
        else:
            status, blocking, advisory = dash(row.get("status")), dash(row.get("blocking")), dash(row.get("advisory"))
        out.append(f"| {g} | {status} | {dash((gate or {}).get('scope'))} | {_tools(gate)} | {blocking} | {advisory} | {_coverage(gate)} |")
    return out


def _incomplete_lines(incomplete: dict[str, list[str]], verdict: dict | None, gates: dict | None = None) -> list[str]:
    """彙整記下的原因，加上判定 JSON 中 incomplete 的閘門與 status_reason；依閘門排序，原文相同只寫一次。
    沒有判定 JSON（判定步驟崩潰、缺席或無法讀取）→ 改以每份 gate JSON 的最終判定（gate_verdict.finalize）列出 incomplete 的閘門
    （#550：以前只列彙整層的原因，自報 incomplete、或自報 pass 但工具沒跑完的閘門都漏列）。這是列出事實，不是判定。"""
    merged: dict[str, list[str]] = {g: list(w) for g, w in incomplete.items()}
    if verdict is None:
        for g, gate in sorted((gates or {}).items()):
            try:
                f = finalize(gate) if isinstance(gate, dict) else None
            except (ValueError, TypeError, KeyError) as e:   # 形狀不對的 gate JSON：列出，不讓彙整崩潰
                f = {"status": "incomplete", "status_reason": f"gate JSON 無法做最終判定（{type(e).__name__}）"}
            if f and f.get("status") == "incomplete":
                why = (f.get("status_reason") or "incomplete（gate JSON 沒有 status_reason）") + "（沒有判定 JSON：依 gate JSON 的最終判定列出）"
                if why not in merged.setdefault(g, []):
                    merged[g].append(why)
    for r in (verdict or {}).get("gates") or []:
        if r.get("status") == "incomplete":
            why = r.get("status_reason") or "incomplete（判定 JSON 沒有 status_reason）"
            if why not in merged.setdefault(r["gate"], []):
                merged[r["gate"]].append(why)
    lines = [f"- {g}：{_cell(w)}" for g in sorted(merged) for w in merged[g]]
    return lines or ["無"]


def _exit_code(verdict: dict | None, problem: str | None = None) -> tuple[str, list[str]]:
    if verdict is None and problem:
        return f"## 7. Exit code: {NONE} — 判定 JSON 無法讀取（{_cell(problem)}；報告彙整不做判定）", []
    if verdict is None:
        return f"## 7. Exit code: {NONE} — 未提供判定 JSON（報告彙整不做判定）", []
    head = f"## 7. Exit code: {verdict.get('exit_code')} — {_cell(verdict.get('reason'))}"
    hypo = verdict.get("hypothetical")
    return head, ([f"假設判定（enforce）：{hypo.get('exit_code')} — {_cell(hypo.get('reason'))}"] if hypo else [])


def _code(v, *, table: bool = True) -> str:
    """PR 可控的識別碼（路徑、規則、agent id）包在程式碼格式裡：換行改成空白；外圍反引號比內容最長的連續反引號多一個；
    表格中的 | 跳脫成 \\|（GFM 在程式碼格式內也以 | 切欄）。空值 → —。"""
    t = re.sub(r"[\r\n]+", " ", "" if v is None else str(v))
    if not t:
        return NONE
    if table:
        t = t.replace("|", "\\|")
    fence = "`" * (max((len(m) for m in re.findall(r"`+", t)), default=0) + 1)
    pad = " " if t.startswith("`") or t.endswith("`") else ""
    return f"{fence}{pad}{t}{pad}{fence}"


def _leg(v) -> str:
    """不是布林值（沒有宣告）→ ?，不寫成 ✗（不成立），以免低估風險；用 is 比較（1 == True）。"""
    return "✓" if v is True else "✗" if v is False else "?"


TRIFECTA = (("accesses_private_data", "私有資料"), ("exposed_to_untrusted_content", "不受信任內容"),
            ("can_communicate_externally", "對外通訊"))


def _trifecta(g0_included: bool, threat_model: dict | None) -> list[str]:
    """威脅模型的 agents[]：每個 agent 一行（三要素 ✓／✗、leg_cut、mitigations）。"""
    if not g0_included:
        return ["G0 未納入"]
    if threat_model is None:
        return ["未提供威脅模型"]
    out = []
    for a in threat_model.get("agents") or []:
        if not isinstance(a, dict):
            continue
        legs = "、".join(f"{label} {_leg(a.get(k))}" for k, label in TRIFECTA)
        mits = "、".join(_code(m, table=False) for m in a.get("mitigations") or []) or NONE
        out.append(f"- {_code(a.get('id'), table=False)}：{legs}；leg_cut：{_code(a.get('trifecta_leg_cut'), table=False)}；"
                   f"mitigations：{mits}")
    return out or ["無 agent"]


PRIORITY_ORDER = ("P0", "P1", "P2", "P3")


def _findings_table(findings: list[dict]) -> list[str]:
    """依 priority（P0→P3，null 最後）排序，同一個 priority 內沿用 findings.json 的順序；不設筆數上限。"""
    rank = lambda f: PRIORITY_ORDER.index(f["priority"]) if f.get("priority") in PRIORITY_ORDER else len(PRIORITY_ORDER)
    rows = []
    for f in sorted(findings, key=rank):
        loc = f.get("location") or {}
        where = loc.get("path") and (loc["path"] + (f":{loc['start_line']}" if loc.get("start_line") else ""))
        rows.append(f"| {_cell(f['id'])} | {f['gate']} | {_code(f['rule_id'])} | {_cell(f.get('priority') or NONE)} | "
                    f"{f['policy_tier']} | {f['evidence_grade']} | {f['validation_status']} | {_code(where)} |")
    if not rows:
        return ["無"]
    return ["| ID | Gate | Rule | Priority | Tier | E | Status | Location |", "|---|---|---|---|---|---|---|---|", *rows]


STATES = ("pass", "fail", "pending", "untested", "not_applicable")


_COV_STRICT = {"fail": 4, "untested": 3, "pending": 2, "pass": 1, "not_applicable": 0}


def _domain_coverage_lines(gates: dict, ctx: Context) -> list[str]:
    """依 docs/09 §8 的 14 個審查領域分列控制覆蓋率（#351）。
    屬於多個領域的控制在每個領域都計一次；同一控制跨閘門重複出現時取較嚴狀態。
    全部 not_applicable → 「不適用」；分母為 0 → 「—」；不屬於任何領域的控制（domains: []）另列於表下並附原因。"""
    if not ctx.review_domains:
        return []
    ctrl_state: dict[str, str] = {}
    for gate in gates.values():
        if not isinstance(gate, dict):
            continue
        for c in gate.get("coverage") or []:
            if not isinstance(c, dict):
                continue
            cid, st = c.get("control_id"), c.get("state")
            if not isinstance(cid, str) or st not in _COV_STRICT:
                continue
            if cid not in ctrl_state or _COV_STRICT[st] > _COV_STRICT[ctrl_state[cid]]:
                ctrl_state[cid] = st

    by_domain: dict[str, list[tuple[str, str]]] = {str(d["id"]): [] for d in ctx.review_domains}
    exempt_seen: list[tuple[str, str, str]] = []
    for cid in sorted(ctrl_state):
        st = ctrl_state[cid]
        doms = ctx.control_domains.get(cid)
        if doms is None:
            continue
        if not doms:
            reason = ctx.domain_exempt_reasons.get(cid) or "未歸屬任何審查領域"
            exempt_seen.append((cid, st, reason))
            continue
        for did in doms:
            if did in by_domain:
                by_domain[did].append((cid, st))

    out = [
        "### 14 審查領域覆蓋率",
        "| 領域 | 覆蓋率 | " + " | ".join(STATES) + " | fail 控制 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for d in ctx.review_domains:
        did = str(d["id"])
        items = by_domain.get(did) or []
        states = [st for _, st in items]
        n = {s: states.count(s) for s in STATES}
        denom = sum(n[s] for s in COUNTED)
        covered = sum(n[s] for s in COVERED)
        if items and n["not_applicable"] == len(items):
            rate = "不適用"
        elif denom == 0:
            rate = NONE
        else:
            rate = f"{covered}/{denom}"
        fails = sorted(cid for cid, st in items if st == "fail")
        fail_cell = "、".join(_code(cid) for cid in fails) if fails else NONE
        label = f"{d['number']}. {_cell(d.get('doc_title') or did)}"
        out.append(f"| {label} | {rate} | " + " | ".join(str(n[s]) for s in STATES) + f" | {fail_cell} |")
    out += ["", "註：同一控制可能屬於多個領域，各領域加總不等於總體覆蓋率。"]
    if exempt_seen:
        out += ["", "不屬於任何領域的控制："]
        for cid, st, reason in exempt_seen:
            out.append(f"- {_code(cid, table=False)}（{st}）：{_cell(reason)}")
    return out


def _coverage_table(gate_ids: list[str], gates: dict, ctx: Context | None = None) -> list[str]:
    """每個閘門一列（沒有 gate JSON → —），最後一列總計；下接 14 審查領域分列（#351）。"""
    def row(label, states):
        n = {s: states.count(s) for s in STATES}
        return (f"| {label} | {sum(n[s] for s in COVERED)}/{sum(n[s] for s in COUNTED)} | "
                + " | ".join(str(n[s]) for s in STATES) + " |")
    out = ["| Gate | 覆蓋率 | " + " | ".join(STATES) + " |", "|---|---|---|---|---|---|---|"]
    every: list = []
    for g in gate_ids:
        if gates.get(g) is None:
            out.append(f"| {g} | " + " | ".join([NONE] * (len(STATES) + 1)) + " |")
            continue
        states = [c.get("state") for c in gates[g].get("coverage") or []]
        every += states
        out.append(row(g, states))
    dom_lines = _domain_coverage_lines(gates, ctx) if ctx is not None else []
    return [*out, row("總計", every), *([""] + dom_lines if dom_lines else [])]


def _human_review(findings: list[dict], violations: list[tuple[str, str, str]]) -> list[str]:
    """review.requires_human 為 true 的發現，以及 #423 違規的發現：各方意見（含少數意見）、人工裁決、違規理由。"""
    why = {}
    for _g, fid, msg in violations:
        why.setdefault(fid, []).append(msg.split("：", 1)[1] if msg.startswith(fid + "：") else msg)
    out = []
    for f in findings:
        review = f.get("review") or {}
        if review.get("requires_human") is not True and f["id"] not in why:
            continue
        out.append(f"- {_code(f['id'], table=False)}（{f['gate']}，{_code(f['rule_id'], table=False)}）")
        for o in review.get("opinions") or []:
            out.append(f"  - {_cell(o.get('role'))}／{_cell(o.get('family'))}／round {_cell(o.get('round'))}：{_cell(o.get('verdict'))}"
                       + ("（少數意見）" if o.get("minority") else ""))
        if review.get("ruling_ref"):
            out.append(f"  - 人工裁決：{_code(review['ruling_ref'], table=False)}")
        out += [f"  - 違規：{_cell(m)}" for m in why.get(f["id"], [])]
    return out or ["無"]


def summary_md(findings_doc: dict, incomplete: dict, inputs: dict, ctx: Context,
               violations: list[tuple[str, str, str]] = ()) -> str:
    """summary.md：config/harness/harness-agent.md §7 的七節固定版面（章節不可省略，INCOMPLETE 節永遠存在）。"""
    gates, verdict = inputs.get("gates") or {}, inputs.get("verdict")
    gate_ids = sorted(set(ctx.enabled_gates) | set(gates) | set(incomplete)
                      | {r.get("gate") for r in (verdict or {}).get("gates") or [] if r.get("gate")})
    commit = (findings_doc["commit"] or "")[:7] or NONE
    g0_included = "G0" in gates or "G0" in (inputs.get("gate_problems") or {}) or inputs.get("g0_findings") is not None
    exit_head, exit_body = _exit_code(verdict, inputs.get("verdict_problem"))
    sections = [
        [f"# VibeSec Summary — {_cell(ctx.project_name or NONE)} @ {commit}  [{(ctx.mode or NONE).upper()}]  tier {ctx.risk_tier or NONE}",
         *([inputs["header_note"]] if inputs.get("header_note") else [])],
        ["## 1. 閘門狀態矩陣", *_matrix(gate_ids, gates, verdict)],
        ["## 2. INCOMPLETE（未完成，不等於通過）", *_incomplete_lines(incomplete, verdict, gates)],
        ["## 3. 致命三要素（G0）", *_trifecta(g0_included, inputs.get("threat_model"))],
        ["## 4. 發現（依 priority）",
         *([f"priority／due_date 無法計算：{ctx.sla_problem}（不套用預設值，#347）"] if ctx.sla_problem else []),
         *([inputs["enrichment_note"]] if inputs.get("enrichment_note") else []),
         *_findings_table(findings_doc["findings"])],
        ["## 5. 控制覆蓋率", *_coverage_table(gate_ids, gates, ctx)],
        ["## 6. 需人工裁決", *_human_review(findings_doc["findings"], list(violations))],
        [exit_head, *exit_body],
    ]
    return "\n\n".join("\n".join(sec) for sec in sections) + "\n"


HARNESS_TODO = "待 harness 補：description（攻擊情境、影響、缺失控制）"


def _mark_harness_todo(f: dict) -> None:
    """程式決定不了的欄位：架構類發現的敘述（docs/10 §3）。schema 的 description 只能是字串 → 省略，notes 標「待 harness 補」；
    harness 只補有這個標記的欄位，不改其他欄位（#318 brief）。"""
    if (f.get("location") or {}).get("kind") == "architecture" and "description" not in f:
        f["notes"] = _append_notes(f.get("notes"), HARNESS_TODO)


def _iso_date_only(val) -> str | None:
    """ISO 日期或時間戳 → YYYY-MM-DD；不合法 → None。"""
    import datetime
    if not isinstance(val, str) or len(val) < 10:
        return None
    try:
        return datetime.date.fromisoformat(val[:10]).isoformat()
    except ValueError:
        return None


def apply_enrichment(findings: list[dict], enrichment: dict | None,
                     enrichment_problem: str | None = None) -> str | None:
    """把 scripts/enrich_cve.py 的富化檔併入 findings 的 epss／epss_date／kev／kev_date（#348、#349）。
    規則（AGENTS.md 規則 4，分欄記錄不混算）：
      - finding 沒有 cve：不動、不寫原因。
      - 富化檔缺席或讀不到（enrichment is None）：epss/epss_date 維持 null；有 enrichment_problem 時 notes 寫明原因，
        並回傳給 summary.md 的提示文字（既有 g1_kev 確認的 kev/kev_date 不被覆蓋）。
      - 富化檔裡沒有這個 CVE：epss/epss_date 填 null（若原本無 kev 亦維持 null），notes 寫「富化檔未涵蓋此 CVE」。
      - epss_status == "ok"：填入 number epss 與查詢日 epss_date；not_found/error/skipped → null，notes 寫明狀態與原因。
      - KEV（#349 補充）：kev=True → kev_date 取富化檔 kev_date（收錄日）；kev=False → kev_date 取 kev_checked_at 的日期（查詢日）；
        kev=None → kev 與 kev_date 皆 null（若原本無 g1_kev 命中），notes 寫明原因。
    回傳給 summary.md 的富化狀態提示（complete 且無問題時回傳 None）。"""
    cves_map = enrichment.get("cves") if isinstance(enrichment, dict) and isinstance(enrichment.get("cves"), dict) else None
    note_for_summary: str | None = None
    if cves_map is None:
        if enrichment is not None:
            enrichment_problem = enrichment_problem or "富化檔格式不符（缺少 cves 對映）"
        if enrichment_problem:
            note_for_summary = f"EPSS／KEV 富化檔不可用：{enrichment_problem}（#348）"
            for f in findings:
                if f.get("cve"):
                    f["epss"], f["epss_date"] = None, None
                    f["notes"] = _append_notes(f.get("notes"), f"EPSS／KEV 富化檔不可用（{enrichment_problem}）")
        return note_for_summary

    if enrichment.get("status") != "complete":
        why = enrichment.get("status_reason") or "狀態非 complete"
        note_for_summary = f"EPSS／KEV 富化未完整（{enrichment.get('status')}）：{why}（#348）"

    for f in findings:
        cve = f.get("cve")
        if not cve:
            continue
        rec = cves_map.get(cve)
        if not isinstance(rec, dict):
            f["epss"], f["epss_date"] = None, None
            if f.get("kev") is None:
                f["kev"], f["kev_date"] = None, None
            f["notes"] = _append_notes(f.get("notes"), "富化檔未涵蓋此 CVE")
            continue

        added_notes: list[str] = []
        # EPSS
        est = rec.get("epss_status")
        edate = _iso_date_only(rec.get("epss_date"))
        eval_num = rec.get("epss")
        if est == "ok" and isinstance(eval_num, (int, float)) and not isinstance(eval_num, bool) \
                and 0.0 <= float(eval_num) <= 1.0 and edate is not None:
            f["epss"], f["epss_date"] = float(eval_num), edate
        else:
            f["epss"], f["epss_date"] = None, None
            why = rec.get("epss_status_reason")
            added_notes.append(f"EPSS {est or 'unavailable'}" + (f"（{why}）" if why else ""))

        # KEV（#349：kev 非 null 時 kev_date 必有值；true=收錄日，false=查詢日 kev_checked_at[:10]）
        kval = rec.get("kev")
        if kval is True:
            kd = _iso_date_only(rec.get("kev_date"))
            if kd is not None:
                f["kev"], f["kev_date"] = True, kd
            elif f.get("kev") is None:
                f["kev"], f["kev_date"] = None, None
                added_notes.append("KEV 為 true 但缺少有效的 kev_date，填 null（#349）")
        elif kval is False:
            kd = _iso_date_only(rec.get("kev_checked_at"))
            if kd is not None:
                f["kev"], f["kev_date"] = False, kd
            elif f.get("kev") is None:
                f["kev"], f["kev_date"] = None, None
                added_notes.append("KEV 為 false 但缺少有效的 kev_checked_at，填 null（#349）")
        else:
            if f.get("kev") is None:
                f["kev"], f["kev_date"] = None, None
            why = rec.get("kev_status_reason")
            added_notes.append(why or "KEV feed 不可用")

        if added_notes:
            f["notes"] = _append_notes(f.get("notes"), *added_notes)
    return note_for_summary


def inherit_first_seen(findings: list[dict], previous_findings: dict | None) -> None:
    """依穩定指紋（fingerprint）從前次 findings.json 繼承首次發現時間 first_seen_at（#540），避免 SLA 每次重算。"""
    if not isinstance(previous_findings, dict):
        return
    prev_map: dict[str, str] = {}
    for pf in previous_findings.get("findings") or []:
        if not isinstance(pf, dict):
            continue
        fp = pf.get("fingerprint")
        ts = pf.get("first_seen_at") or pf.get("created_at")
        if isinstance(fp, str) and fp and isinstance(ts, str) and ts:
            if fp not in prev_map or ts < prev_map[fp]:
                prev_map[fp] = ts
    for f in findings:
        fp = f.get("fingerprint")
        if fp and fp in prev_map:
            f["first_seen_at"] = prev_map[fp]
        elif not f.get("first_seen_at"):
            f["first_seen_at"] = f["created_at"]


def assign_priority(findings: list[dict], threat_model, ctx: Context) -> None:
    """docs/10 §5 的查表（scripts/priority.py）：填 priority、due_date，固定字樣附在 notes（#347）。
    exposure 取受驗樹的威脅模型（--threat-model）；授權類與發布信任類用 review_risk 的分類，不另寫清單。
    SLA 讀不到 → priority、due_date 都是 null，notes 寫明原因（不套預設值，AGENTS.md 規則 2）。"""
    exposure, exposure_note = priority.exposure_of(threat_model)
    for f in findings:
        if ctx.sla_days is None:
            f["priority"], f["due_date"] = None, None
            f["notes"] = _append_notes(f.get("notes"), f"priority：{ctx.sla_problem}，不套用預設值，priority 與 due_date 填 null（#347）")
            continue
        p, notes = priority.priority_for(f, exposure, review_risk.risk_class(f["rule_id"], ctx.rule_controls))
        if f.get("kev") is True and exposure_note:   # exposure 只在 KEV 那一列被查
            notes = [exposure_note, *notes]
        f["priority"], f["due_date"] = p, priority.due_date(f.get("first_seen_at") or f["created_at"], p, ctx.sla_days)
        f["notes"] = _append_notes(f.get("notes"), *notes)


def build(inputs: dict, ctx: Context) -> dict:
    """報告彙整的純函式（見模組說明）。回傳 {"findings", "risk_register", "sarif", "summary_md", "incomplete"}。"""
    gates = inputs.get("gates") or {}
    problems = inputs.get("gate_problems") or {}
    if inputs.get("verdict") is not None and verdict_problem(inputs["verdict"]):
        inputs = {**inputs, "verdict": None, "verdict_problem": verdict_problem(inputs["verdict"])}
    incomplete: dict[str, list[str]] = {}
    add = lambda g, why: incomplete.setdefault(g, []).append(why)
    for g, whys in sorted(problems.items()):
        for why in [whys] if isinstance(whys, str) else whys:   # 外層可能給一個閘門多個原因（gate JSON、G0 的發現與威脅模型）
            add(g, why)
    findings = []
    for entry in inputs.get("sarif") or []:
        if entry.get("results") is None:   # SARIF 缺席或無法解析（read_sarif 回傳 None）
            add(entry["gate"], f"{entry['tool']}：{entry.get('error') or 'SARIF 缺席或無法解析'}")
            continue
        if entry.get("error"):   # 工具自報執行失敗：結果可能不完整，發現照列，但不算跑完（incomplete ≠ pass）
            add(entry["gate"], f"{entry['tool']}：{entry['error']}（發現照列）")
        gate = gates.get(entry["gate"])
        if gate is None:   # 發現的 created_at 取 gate JSON 的 finished_at：沒有就無法決定，不輸出（不猜時間）
            add(entry["gate"], f"缺 gate JSON，無法決定 created_at：{entry['tool']} 的 SARIF 發現不輸出")
            continue
        findings += _sarif_findings(entry, gate, ctx, lambda why, g=entry["gate"]: add(g, why), gates)
    g0 = inputs.get("g0_findings")
    if g0 is not None:
        if gates.get("G0") is None:
            add("G0", "缺 gate JSON，無法決定 created_at：G0 的發現不輸出")
        else:
            findings += _g0_findings(g0, gates["G0"], ctx, lambda why: add("G0", why))
    review = inputs.get("review_findings")
    if review is not None:
        if gates.get("G4") is None:
            add("G4", "缺 gate JSON，無法決定 created_at：審查發現不輸出")
        else:
            findings += _review_findings(review, gates["G4"], ctx, lambda why: add("G4", why))
    for f in findings:
        _mark_harness_todo(f)
    violations = family_violations(findings, ctx)
    for g, _fid, why in violations:
        add(g, why)
    if inputs.get("high_risk_review") is not None:
        import g4_review
        import high_risk_review
        hr_ev = high_risk_review.evaluate_project(inputs["high_risk_review"], g4_review.load_cfg(ROOT), min_families=ctx.min_families)
        hr_viols = high_risk_review.apply_to_findings(findings, hr_ev, min_families=ctx.min_families, rule_controls=ctx.rule_controls)
        for g, _fid, why in hr_viols:
            add(g, why)
        violations = violations + hr_viols
    provided = set(gates) | set(problems) | {e["gate"] for e in inputs.get("sarif") or []} | ({"G4"} if review else set()) | ({"G0"} if g0 else set())
    for g in ctx.enabled_gates:
        if g not in provided:
            add(g, inputs.get("not_included_reason") or NOT_INCLUDED)
    finished = sorted(g["finished_at"] for g in gates.values() if g.get("finished_at"))
    commits = sorted({g.get("commit") for g in gates.values() if g.get("commit")})
    if len(commits) > 1:   # 混到不同執行的產物：不猜哪一個對，報告的 commit 填 null，每個有 gate JSON 的閘門都 incomplete
        why = ("gate JSON 的 commit 不一致（" + "、".join(f"{g} {(gates[g].get('commit') or '—')[:7]}" for g in sorted(gates))
               + "），無法確定是同一次執行")
        for g in sorted(gates):
            add(g, why)
        commits = []
    merged: dict[str, int] = {}
    unique = _ordered_unique(findings, merged)
    enrichment_note = apply_enrichment(unique, inputs.get("enrichment"), inputs.get("enrichment_problem"))
    if enrichment_note:
        inputs = {**inputs, "enrichment_note": enrichment_note}
    inherit_first_seen(unique, inputs.get("previous_findings"))
    assign_priority(unique, inputs.get("threat_model"), ctx)
    for g, why in count_mismatches(unique, gates, merged).items():
        add(g, why)
    doc = {"schema": "schemas/finding.schema.json", "generated_at": finished[-1] if finished else None,
           "commit": commits[0] if commits else None, "mode": ctx.mode, "risk_tier": ctx.risk_tier,
           "findings": unique}
    incomplete = {g: incomplete[g] for g in sorted(incomplete)}
    return {"findings": doc, "risk_register": risk_register(doc, inputs, ctx), "sarif": merged_sarif(inputs.get("sarif") or [], ctx),
            "summary_md": summary_md(doc, incomplete, inputs, ctx, violations), "incomplete": incomplete}


OUTPUTS = {"findings": "findings.json", "risk_register": "risk_register.json", "sarif": "vibesec.sarif",
           "summary_md": "summary.md"}
GATE_SPEC = re.compile(r"^(G[0-6])=(.+)$")
SARIF_SPEC = re.compile(r"^(G[0-6]):([A-Za-z0-9._-]+)=(.+)$")


class UsageError(Exception):
    pass


def _parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)
    ap.add_argument("--gate", action="append", default=[], help="G<N>=<gate JSON>")
    ap.add_argument("--sarif", action="append", default=[], help="G<N>:<tool>=<SARIF>")
    ap.add_argument("--g0-findings")
    ap.add_argument("--review-findings", help="G4=<g4_review gate --findings-out 的輸出>")
    ap.add_argument("--verdict", help="gate_verdict enforce --json-out 的輸出")
    ap.add_argument("--threat-model")
    ap.add_argument("--enrichment", help="scripts/enrich_cve.py 寫出的 EPSS／KEV 富化 JSON（#348）")
    ap.add_argument("--previous-findings", help="前次執行的 findings.json，依 fingerprint 繼承 first_seen_at 計算 SLA due_date（#540）")
    ap.add_argument("--high-risk-review", help="非 G4 高風險發現的多模型審查紀錄 YAML（reviews/high-risk/<commit>.yaml，#467）")
    ap.add_argument("--not-included-reason")
    ap.add_argument("--header-note", help="summary.md 開頭的補充說明（例如 nightly 涵蓋哪些閘門，#350）")
    ap.add_argument("--scope", choices=sarif_gate.SCOPES, default="diff",
                    help="後備範圍：只用於沒有提供 gate JSON 的 G1／G2；政策例外依各閘門 JSON 的 scope 判定（#532）")
    ap.add_argument("--out-dir", required=True)
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:   # argparse 的錯誤一律是退出碼 2（不讓 SystemExit 穿出 main）
        raise UsageError("參數不合法") if e.code else e
    gates = {}
    for spec in a.gate:
        m = GATE_SPEC.match(spec)
        if not m:
            raise UsageError(f"--gate {spec!r}：格式是 G<N>=<路徑>，N 為 0–6")
        if m.group(1) in gates:
            raise UsageError(f"--gate {m.group(1)} 指定了兩次")
        gates[m.group(1)] = m.group(2)
    sarifs = []
    for spec in a.sarif:
        m = SARIF_SPEC.match(spec)
        if not m:
            raise UsageError(f"--sarif {spec!r}：格式是 G<N>:<工具>=<路徑>")
        sarifs.append(m.groups())
    review = None
    if a.review_findings is not None:
        m = GATE_SPEC.match(a.review_findings)
        if not m or m.group(1) != "G4":
            raise UsageError(f"--review-findings {a.review_findings!r}：格式是 G4=<路徑>（只有 G4 有審查發現）")
        review = m.group(2)
    return a, gates, sarifs, review


def _read_json(path: str) -> tuple[dict | None, str | None]:
    p = pathlib.Path(path)
    if not p.is_file():
        return None, f"{path} 不存在"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, f"{path} 無法解析（{type(e).__name__}）"
    return (data, None) if isinstance(data, dict) else (None, f"{path} 不是 JSON 物件")


def _read_yaml(path: str) -> tuple[dict | None, str | None]:
    import yaml
    p = pathlib.Path(path)
    if not p.is_file():
        return None, f"{path} 不存在"
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as e:
        return None, f"{path} 無法解析（{type(e).__name__}）"
    return (data, None) if isinstance(data, dict) else (None, f"{path} 不是 YAML 對映")


def _sarif_version(doc: dict | None) -> str | None:
    runs = (doc or {}).get("runs") if isinstance(doc, dict) else None
    run = runs[0] if isinstance(runs, list) and runs and isinstance(runs[0], dict) else {}
    driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
    driver = driver if isinstance(driver, dict) else {}
    return driver.get("version") or driver.get("semanticVersion") or None


def read_inputs(gate_specs: dict, sarifs: list, review: str | None, a) -> dict:
    """讀檔（外層）：參數指定的檔案缺席或無法解析 → gate_problems（該閘門 incomplete），不拋例外、不略過。"""
    problems: dict[str, list[str]] = {}
    gates = {}
    for g, v in _load_gates([f"{g}={p}" for g, p in gate_specs.items()], ROOT).items():
        if v is None:
            problems.setdefault(g, []).append(f"{gate_specs[g]} 不存在（incomplete ≠ pass）")
        elif isinstance(v, dict):
            gates[g] = v
        else:
            problems.setdefault(g, []).append(f"{gate_specs[g]}：{v.reason}")
    entries = []
    for g, tool, path in sarifs:
        results, error = sarif_gate.read_sarif(pathlib.Path(path))
        doc = _read_json(path)[0] if results is not None else None
        entries.append({"gate": g, "tool": tool, "path": path, "version": _sarif_version(doc),
                        "results": results, "error": error, "doc": doc})
    inputs = {"gates": gates, "sarif": entries, "not_included_reason": a.not_included_reason,
              "header_note": a.header_note}
    for key, gate, path, reader in (("g0_findings", "G0", a.g0_findings, _read_json),
                                    ("review_findings", "G4", review, _read_json),
                                    ("threat_model", "G0", a.threat_model, _read_yaml)):
        if path is None:
            continue
        data, problem = reader(path)
        if problem:
            problems.setdefault(gate, []).append(problem)
        else:
            inputs[key] = data
    if a.verdict is not None:
        inputs["verdict"], inputs["verdict_problem"] = _read_json(a.verdict)
    if a.enrichment is not None:
        inputs["enrichment"], inputs["enrichment_problem"] = _read_json(a.enrichment)
    if a.previous_findings is not None:
        inputs["previous_findings"], _ = _read_json(a.previous_findings)
    if a.high_risk_review is not None:
        inputs["high_risk_review"], _ = _read_yaml(a.high_risk_review)
    inputs["gate_problems"] = problems
    return inputs


def render(out: dict) -> dict[str, str]:
    """四份報告的檔案內容（確定性：鍵的順序固定、不排序、結尾換行）。"""
    dump = lambda v: json.dumps(v, ensure_ascii=False, indent=2) + "\n"
    return {name: (out[key] if key == "summary_md" else dump(out[key])) for key, name in OUTPUTS.items()}


def main(argv=None, *, policy_root: pathlib.Path = ROOT) -> int:
    """退出碼：四份檔案都寫出 → 0（即使有閘門 incomplete）；參數不合法、讀不到受信任的政策、目錄或 schema、發現不符合 finding schema（四份都不寫出）、寫檔失敗 → 2。
    不使用 1（報告彙整不做判定）；selftest 子命令失敗是 1（與其他腳本相同）。"""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    try:
        a, gate_specs, sarifs, review = _parse_args(argv)
    except UsageError as e:
        print(f"build_reports：{e}", file=sys.stderr)
        return 2
    from vibesec_policy import load_policy
    policy, problem = load_policy(policy_root)
    if problem:
        print(f"build_reports：受信任的政策讀不到（{problem}）", file=sys.stderr)
        return 2
    try:   # 受信任樹的目錄與 schema：讀不到就不能產生報告（不是某個閘門 incomplete）
        ctx = context(policy, project_root=policy.root, scope=a.scope)
        validator = gate_result._finding_validator()
        json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8"))
    except Exception as e:
        print(f"build_reports：受信任的目錄或 schema 讀不到（{type(e).__name__}：{e}）", file=sys.stderr)
        return 2
    out = build(read_inputs(gate_specs, sarifs, review, a), ctx)
    # 寫檔前以受信任的 finding schema 驗證每一筆（#318 PR B）：不合格是程式錯誤，四份都不寫出（不輸出沒驗證過的發現，#185）
    bad = [f"{f.get('id')}：{e.message} @ {list(e.path)}" for f in out["findings"]["findings"]
           for e in sorted(validator.iter_errors(f), key=str)]
    if bad:
        print(f"build_reports：{len(bad)} 項不符合 finding schema，報告未寫出：" + "；".join(bad[:5]), file=sys.stderr)
        return 2
    try:
        d = pathlib.Path(a.out_dir)
        d.mkdir(parents=True, exist_ok=True)
        for name, text in render(out).items():
            (d / name).write_text(text, encoding="utf-8")
    except OSError as e:
        print(f"build_reports：寫檔失敗（{type(e).__name__}：{e}）", file=sys.stderr)
        return 2
    print(f"build_reports：寫出 {len(OUTPUTS)} 份報告到 {a.out_dir}；發現 {len(out['findings']['findings'])} 筆；"
          f"incomplete 閘門：{'、'.join(out['incomplete']) or '無'}")
    return 0


def selftest() -> list[str]:
    """同一組輸入跑兩次，四份輸出逐位元組相同；findings.json 每筆通過 finding schema；缺檔仍是 0、參數錯誤是 2。
    完整的行為測試在 tests/test_build_reports.py。"""
    import contextlib, io, tempfile
    from vibesec_policy import temp_policy_root
    fails = []
    # 證據等級依判定來源（#519）：G6 的 LLM 評分器 → E1、決定性斷言 → E2、來源不明 → E1；G5 api-probes → E3
    for args, want in ((("G6", "vibesec-g6", "promptfoo-redteam"), "E1"), (("G6", "vibesec-g6", "promptfoo-eval"), "E2"),
                       (("G6", "vibesec-g6", "garak"), "E2"), (("G6", "vibesec-g6", None), "E1"),
                       (("G5", "vibesec-g5-api-probes", None), "E3"), (("G5", "zap", None), "E1")):
        if evidence_grade(*args) != want:
            fails.append(f"evidence_grade{args} 應為 {want}（#519；得到 {evidence_grade(*args)}）")
    gate = {"gate": "G3", "status": "pass", "status_reason": None, "mode": "shadow", "risk_tier": "L3", "scope": "diff",
            "diff_base": None, "commit": "0" * 40, "started_at": "2026-12-03T04:00:00+00:00",
            "finished_at": "2026-12-03T04:05:06+00:00", "tools": [], "findings_count": {"blocking": 0, "advisory": 1},
            "coverage": []}
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "version": "1.179.0"}}, "results": [
        {"ruleId": "vibesec.g3.actions-curl-pipe-shell", "message": {"text": "a|b`c"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x|`y.yml"}, "region": {"startLine": 3}}}]}]}]}
    with temp_policy_root() as root, tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        t = pathlib.Path(d)
        (t / "g3.json").write_text(json.dumps(gate), encoding="utf-8")
        (t / "s.sarif").write_text(json.dumps(sarif), encoding="utf-8")
        args = ["--gate", f"G3={t / 'g3.json'}", "--gate", f"G2={t / 'nope.json'}", "--sarif", f"G3:semgrep={t / 's.sarif'}"]
        rcs = [main([*args, "--out-dir", str(t / o)], policy_root=root) for o in ("a", "b")]
        if rcs != [0, 0]:
            fails.append(f"缺 G2 gate JSON 時退出碼應為 0：{rcs}")
        for name in OUTPUTS.values():
            a, b = t / "a" / name, t / "b" / name
            if not (a.is_file() and b.is_file() and a.read_bytes() == b.read_bytes()):
                fails.append(f"{name}：兩次輸出不是逐位元組相同")
        try:
            validator = gate_result._finding_validator()
            for f in json.loads((t / "a/findings.json").read_text(encoding="utf-8"))["findings"]:
                errs = [e.message for e in validator.iter_errors(f)]
                if errs:
                    fails.append(f"{f.get('id')} 不符合 finding schema：{errs[:2]}")
        except Exception as e:
            fails.append(f"findings.json 無法驗證：{type(e).__name__}")
        md = (t / "a/summary.md").read_text(encoding="utf-8") if (t / "a/summary.md").is_file() else ""
        if "- G2：" not in md:
            fails.append("缺 G2 gate JSON 時 INCOMPLETE 節沒有 G2")
        if main(["--gate", "G9=x", "--out-dir", str(t / "c")], policy_root=root) != 2:
            fails.append("參數不合法時退出碼應為 2")
    return fails


if __name__ == "__main__":
    sys.exit(main())
