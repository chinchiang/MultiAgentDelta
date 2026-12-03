#!/usr/bin/env python3
"""VibeSec 報告彙整（report aggregation，#318）：把閘門結果、工具 SARIF、審查發現與判定結果，確定性地轉成
findings.json、risk_register.json、vibesec.sarif、summary.md。不做判定（GLOSSARY.md「報告彙整」）。

公開入口（interface）：
  context(policy, *, project_root, scope) -> Context
      外層：讀受信任樹的目錄與政策脈絡（sarif_gate.load_context、cwe-map、CWE 目錄、啟用的閘門），綁定受驗樹的政策例外。
  build(inputs, ctx) -> {"findings": findings.json 的內容, ...}
      純函式：不讀檔、不碰 git、不取執行當下的時間（可重現：同一組輸入，輸出相同）。
      inputs：
        gates  {閘門: gate JSON}
        sarif  [{gate, tool, path, version, results, error, doc}]：results／error 是外層 sarif_gate.read_sarif 的結果，
               doc 是原始 SARIF（檔案缺席或無法解析時為 null），串接進 vibesec.sarif
        gate_problems        {閘門: 原因}：參數指定了 gate JSON，但檔案缺席或無法解析（外層填入）
        not_included_reason  沒有提供任何輸入的閘門的原因文字（--not-included-reason；預設 NOT_INCLUDED）
      回傳的 sarif 是 vibesec.sarif：各工具 SARIF 的 runs[] 原樣串接，依閘門與工具名稱排序，每個 run 的 properties
      加上 vibesec_gate；G2 的 run 移除所有 snippet 與 contextRegion（AGENTS.md 規則 7：祕密只留遮罩與指紋）。
      回傳的 incomplete 是 {閘門: [原因…]}（依閘門排序）：報告層級的未完成原因，寫進 summary.md 的 INCOMPLETE 節。
      vibesec.yaml 中 enabled: true 的閘門每一個都要列出：參數指定的檔案缺席或無法解析、SARIF 缺席或無法解析、
      缺 gate JSON（無法決定 created_at，該閘門的 SARIF 發現不輸出），或完全沒有提供輸入，都不能略過（規則 2）。
"""
from __future__ import annotations
import copy, dataclasses, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # python3 -I 時腳本目錄不在 sys.path
import gate_result  # noqa: E402  每筆發現都由 gate_result.finding 產生（ID 與欄位檢查只有一份）
import sarif_gate  # noqa: E402  tier 與規則對應重用 to_findings，不另寫一份

ROOT = pathlib.Path(__file__).resolve().parent.parent
NOT_INCLUDED = "本次執行未納入"   # 沒有提供輸入的閘門的預設原因；nightly 等呼叫端以 --not-included-reason 指定（#350）
SECRET_GATES = ("G2",)                       # 這些閘門的 SARIF run 不得帶原文片段進 vibesec.sarif
STRIP_KEYS = frozenset({"snippet", "contextRegion"})
SEVERITY_NOTE = "severity：SARIF 沒有文字型的嚴重度，填 null（數值型 security-severity 與 level 不換算，AGENTS.md 規則 4）"


@dataclasses.dataclass(frozen=True)
class Context:
    """build() 需要的政策與目錄（context() 建立）。"""
    pol: dict                 # sarif_gate.load_context：to_findings 的規則對應與 tier
    project: object           # Policy.for_project：受驗樹的政策例外（ProjectPolicy）
    rules: dict               # cwe-map 的 rules（規則 → title、cwe、control_ids）
    cwes: frozenset           # CWE 目錄（config/catalogs/）
    mode: str | None
    risk_tier: str | None
    enabled_gates: tuple      # vibesec.yaml 中 enabled: true 的閘門 ID


def context(policy, *, project_root: pathlib.Path, scope: str) -> Context:
    """policy：vibesec_policy.load_policy 的結果（受信任樹）；project_root：受驗樹（政策例外）；scope：diff／full。"""
    rules = (sarif_gate._yaml(ROOT / "config/catalogs/cwe-map.yaml").get("rules") or {})
    cfg = sarif_gate._yaml(pathlib.Path(policy.root) / "vibesec.yaml")
    return Context(pol=sarif_gate.load_context(policy), project=policy.for_project(project_root, scope=scope),
                   rules=rules, cwes=frozenset(gate_result.known_cwes()), mode=policy.mode, risk_tier=policy.risk_tier,
                   enabled_gates=tuple(enabled_gates(cfg)))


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


def _sarif_findings(entry: dict, gate: dict, ctx: Context) -> list[dict]:
    out = []
    rules = _rules_by_id(entry.get("doc"))
    for r in entry.get("results") or []:
        line = _start_line(r)
        severity = _severity(r, rules.get(r.get("ruleId")))
        for f in sarif_gate.to_findings(entry["tool"], [r], ctx.pol, ctx.project):
            meta = ctx.rules.get(f["rule_id"]) or {}
            controls = list(meta.get("control_ids") or [])
            notes = [] if severity else [SEVERITY_NOTE]
            cwe = meta.get("cwe")
            if not meta:
                cwe, why = _tool_cwe(r, rules.get(r.get("ruleId")), ctx.cwes)
                notes.append(why)
            if len(controls) > 1:   # control_id 只能放一個：取第一個，notes 列出全部（#318 brief）
                notes.append("control_ids：" + "、".join(controls))
            out.append(gate_result.finding(
                gate=entry["gate"], rule_id=f["rule_id"], title=meta.get("title") or f["rule_id"], evidence_grade="E1",
                policy_tier=f["policy_tier"], sources={"tool": entry["tool"], "tool_version": entry.get("version")},
                location={"kind": location_kind(entry["gate"], entry["tool"]), "path": f["location"] or None, "start_line": line},
                commit=gate.get("commit"), created_at=gate["finished_at"], cwe=cwe, severity=severity,
                control_id=controls[0] if controls else None,
                evidence_refs=[{"kind": "tool_output", "ref": entry["path"]}], notes="；".join(notes) or None,
                exception=f.get("exception")))   # 命中的政策例外（只把 blocking 降為 advisory，發現保留）原樣帶入
    return out


def _strip(value):
    """遞迴移除 STRIP_KEYS（不論出現在 region、relatedLocations、codeFlows 或其他位置）。"""
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in STRIP_KEYS}
    if isinstance(value, list):
        return [_strip(v) for v in value]
    return value


def merged_sarif(entries: list[dict]) -> dict:
    """vibesec.sarif：見模組說明。read_sarif 拒絕的（results 為 None）或沒有原始 SARIF 的輸入不串接。"""
    runs = []
    for entry in sorted(entries, key=lambda e: (e["gate"], e["tool"])):
        doc = entry.get("doc")
        if not isinstance(doc, dict) or entry.get("results") is None:   # read_sarif 拒絕的 SARIF 不串接（閘門已記 incomplete）
            continue
        for run in doc.get("runs") or []:
            if not isinstance(run, dict):
                continue
            run = _strip(run) if entry["gate"] in SECRET_GATES else copy.deepcopy(run)
            props = run.get("properties") if isinstance(run.get("properties"), dict) else {}
            run["properties"] = {**props, "vibesec_gate": entry["gate"]}
            runs.append(run)
    return {"$schema": gate_result.SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def _sort_key(f: dict) -> tuple:
    loc = f.get("location") or {}
    src = f.get("sources") or {}
    return (f["gate"], f["rule_id"], loc.get("path") or "", loc.get("start_line") or 0,
            src.get("tool") or "", src.get("tool_version") or "")


def _ordered_unique(findings: list[dict]) -> list[dict]:
    """依閘門、rule_id、path、start_line 排序（工具名稱與版本只用來讓結果確定）；發現 ID 重複時只留排序最前面的一筆，
    其他來源的工具與版本寫進 notes。tier 取最嚴：升為 blocking 時拿掉 exception（例外只把 blocking 降為 advisory）。
    注意：ID 相同 ＝ 規則、路徑、行號相同，而 tier 只由規則與路徑決定（project.classify），所以重複的發現 tier 目前一定相同；
    取最嚴是防禦性的寫法，以免日後 tier 的來源改變時悄悄取到較寬的那筆。"""
    kept: dict[str, dict] = {}
    others: dict[str, list[str]] = {}
    for f in sorted(findings, key=_sort_key):
        first = kept.get(f["id"])
        if first is None:
            kept[f["id"]] = f
            continue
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
        f["notes"] = "；".join(x for x in (f.get("notes"), "其他來源：" + "、".join(srcs)) if x)
    return list(kept.values())


def build(inputs: dict, ctx: Context) -> dict:
    """報告彙整的純函式（見模組說明）。回傳 {"findings", "sarif", "incomplete"}。"""
    gates = inputs.get("gates") or {}
    problems = inputs.get("gate_problems") or {}
    incomplete: dict[str, list[str]] = {}
    add = lambda g, why: incomplete.setdefault(g, []).append(why)
    for g, why in sorted(problems.items()):
        add(g, why)
    findings = []
    for entry in inputs.get("sarif") or []:
        if entry.get("results") is None:   # SARIF 缺席或無法解析（read_sarif 回傳 None）
            add(entry["gate"], f"{entry['tool']}：{entry.get('error') or 'SARIF 缺席或無法解析'}")
            continue
        gate = gates.get(entry["gate"])
        if gate is None:   # 發現的 created_at 取 gate JSON 的 finished_at：沒有就無法決定，不輸出（不猜時間）
            add(entry["gate"], f"缺 gate JSON，無法決定 created_at：{entry['tool']} 的 SARIF 發現不輸出")
            continue
        findings += _sarif_findings(entry, gate, ctx)
    provided = set(gates) | set(problems) | {e["gate"] for e in inputs.get("sarif") or []}
    for g in ctx.enabled_gates:
        if g not in provided:
            add(g, inputs.get("not_included_reason") or NOT_INCLUDED)
    finished = sorted(g["finished_at"] for g in gates.values() if g.get("finished_at"))
    commits = sorted({g.get("commit") for g in gates.values() if g.get("commit")})
    doc = {"schema": "schemas/finding.schema.json", "generated_at": finished[-1] if finished else None,
           "commit": commits[0] if commits else None, "mode": ctx.mode, "risk_tier": ctx.risk_tier,
           "findings": _ordered_unique(findings)}
    return {"findings": doc, "sarif": merged_sarif(inputs.get("sarif") or []), "incomplete": {g: incomplete[g] for g in sorted(incomplete)}}
