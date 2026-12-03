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
        sarif  [{gate, tool, path, version, results, error}]：results／error 是外層 sarif_gate.read_sarif 的結果
"""
from __future__ import annotations
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # python3 -I 時腳本目錄不在 sys.path
import gate_result  # noqa: E402  每筆發現都由 gate_result.finding 產生（ID 與欄位檢查只有一份）
import sarif_gate  # noqa: E402  tier 與規則對應重用 to_findings，不另寫一份

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEVERITY_NOTE = "severity：SARIF 沒有文字型的嚴重度，填 null（數值型 security-severity 與 level 不換算，AGENTS.md 規則 4）"


def context(policy, *, project_root: pathlib.Path, scope: str) -> dict:
    """policy：vibesec_policy.load_policy 的結果（受信任樹）；project_root：受驗樹（政策例外）；scope：diff／full。"""
    rules = (sarif_gate._yaml(ROOT / "config/catalogs/cwe-map.yaml").get("rules") or {})
    return {"pol": sarif_gate.load_context(policy), "project": policy.for_project(project_root, scope=scope),
            "rules": rules, "mode": policy.mode, "risk_tier": policy.risk_tier}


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
                evidence_refs=[{"kind": "tool_output", "ref": entry["path"]}], notes=SEVERITY_NOTE))
    return out


def build(inputs: dict, ctx: dict) -> dict:
    gates = inputs.get("gates") or {}
    findings = []
    for entry in inputs.get("sarif") or []:
        gate = gates.get(entry["gate"])
        if gate is None:
            continue
        findings += _sarif_findings(entry, gate, ctx)
    finished = sorted(g["finished_at"] for g in gates.values() if g.get("finished_at"))
    commits = sorted({g.get("commit") for g in gates.values() if g.get("commit")})
    doc = {"schema": "schemas/finding.schema.json", "generated_at": finished[-1] if finished else None,
           "commit": commits[0] if commits else None, "mode": ctx.get("mode"), "risk_tier": ctx.get("risk_tier"),
           "findings": findings}
    return {"findings": doc}
