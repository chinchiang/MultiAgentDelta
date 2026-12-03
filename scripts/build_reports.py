#!/usr/bin/env python3
"""VibeSec 報告彙整（report aggregation，#318）：把閘門結果、工具 SARIF、審查發現與判定結果，確定性地轉成
findings.json、risk_register.json、vibesec.sarif、summary.md。不做判定（GLOSSARY.md「報告彙整」）。

公開入口（interface）：
  context(policy, *, project_root, scope) -> ctx
      外層：讀受信任樹的目錄與政策脈絡（sarif_gate.load_context、cwe-map），綁定受驗樹的政策例外。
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
import copy, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # python3 -I 時腳本目錄不在 sys.path
import gate_result  # noqa: E402  每筆發現都由 gate_result.finding 產生（ID 與欄位檢查只有一份）
import sarif_gate  # noqa: E402  tier 與規則對應重用 to_findings，不另寫一份

ROOT = pathlib.Path(__file__).resolve().parent.parent
NOT_INCLUDED = "本次執行未納入"   # 沒有提供輸入的閘門的預設原因；nightly 等呼叫端以 --not-included-reason 指定（#350）
SECRET_GATES = ("G2",)                       # 這些閘門的 SARIF run 不得帶原文片段進 vibesec.sarif
STRIP_KEYS = frozenset({"snippet", "contextRegion"})
SEVERITY_NOTE = "severity：SARIF 沒有文字型的嚴重度，填 null（數值型 security-severity 與 level 不換算，AGENTS.md 規則 4）"


def context(policy, *, project_root: pathlib.Path, scope: str) -> dict:
    """policy：vibesec_policy.load_policy 的結果（受信任樹）；project_root：受驗樹（政策例外）；scope：diff／full。"""
    rules = (sarif_gate._yaml(ROOT / "config/catalogs/cwe-map.yaml").get("rules") or {})
    cfg = sarif_gate._yaml(pathlib.Path(policy.root) / "vibesec.yaml")
    return {"pol": sarif_gate.load_context(policy), "project": policy.for_project(project_root, scope=scope),
            "rules": rules, "mode": policy.mode, "risk_tier": policy.risk_tier, "enabled_gates": enabled_gates(cfg)}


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


def _sarif_findings(entry: dict, gate: dict, ctx: dict) -> list[dict]:
    out = []
    for r in entry.get("results") or []:
        line = _start_line(r)
        for f in sarif_gate.to_findings(entry["tool"], [r], ctx["pol"], ctx["project"]):
            meta = ctx["rules"].get(f["rule_id"]) or {}
            controls = list(meta.get("control_ids") or [])
            out.append(gate_result.finding(
                gate=entry["gate"], rule_id=f["rule_id"], title=meta.get("title") or f["rule_id"], evidence_grade="E1",
                policy_tier=f["policy_tier"], sources={"tool": entry["tool"], "tool_version": entry.get("version")},
                location={"kind": "code", "path": f["location"] or None, "start_line": line},
                commit=gate.get("commit"), created_at=gate["finished_at"], cwe=meta.get("cwe"),
                control_id=controls[0] if controls else None,
                evidence_refs=[{"kind": "tool_output", "ref": entry["path"]}], notes=SEVERITY_NOTE,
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
    runs = []
    for entry in sorted(entries, key=lambda e: (e["gate"], e["tool"])):
        doc = entry.get("doc")
        if not isinstance(doc, dict):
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
        src = f.get("sources") or {}
        others.setdefault(f["id"], []).append(" ".join(x for x in (src.get("tool"), src.get("tool_version")) if x))
        if f["policy_tier"] == "blocking" and first["policy_tier"] != "blocking":
            first["policy_tier"] = "blocking"
            first.pop("exception", None)
    for fid, srcs in others.items():
        f = kept[fid]
        f["notes"] = "；".join(x for x in (f.get("notes"), "其他來源：" + "、".join(srcs)) if x)
    return list(kept.values())


def build(inputs: dict, ctx: dict) -> dict:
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
    for g in ctx.get("enabled_gates") or []:
        if g not in provided:
            add(g, inputs.get("not_included_reason") or NOT_INCLUDED)
    finished = sorted(g["finished_at"] for g in gates.values() if g.get("finished_at"))
    commits = sorted({g.get("commit") for g in gates.values() if g.get("commit")})
    doc = {"schema": "schemas/finding.schema.json", "generated_at": finished[-1] if finished else None,
           "commit": commits[0] if commits else None, "mode": ctx.get("mode"), "risk_tier": ctx.get("risk_tier"),
           "findings": _ordered_unique(findings)}
    return {"findings": doc, "sarif": merged_sarif(inputs.get("sarif") or []), "incomplete": {g: incomplete[g] for g in sorted(incomplete)}}
