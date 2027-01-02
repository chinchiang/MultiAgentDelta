#!/usr/bin/env python3
"""G4 以外高風險發現的多模型審查紀錄驗證與彙整接線（AGENTS.md 規則 6，#467）。

沿用：
  - scripts/review_risk.py 的高風險分類（唯一來源）；
  - scripts/g4_review.py 的模型家族計算（counted_family）、簽章呼叫紀錄驗證（_verify_call_envelope）
    與外部核准規則（external_trust）；
  - scripts/vibesec_providers.py 的資料分級驗證（may_send，規則 7）。

用法：
  python3 scripts/high_risk_review.py selftest
"""
from __future__ import annotations
import json, pathlib, sys
from jsonschema import Draft202012Validator

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import g4_review  # noqa: E402
import review_risk  # noqa: E402
import vibesec_providers  # noqa: E402

SCHEMA_PATH = ROOT / "schemas/high-risk-review.schema.json"
SUBAGENT_PROVIDER = "claude-code-subagent"


def _validator() -> Draft202012Validator:
    return Draft202012Validator(
        json.loads(SCHEMA_PATH.read_text(encoding="utf-8")),
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )


def evaluate(
    record: dict,
    cfg: dict,
    *,
    min_families: int = 2,
    call_records: dict[str, dict | None] | None = None,
    verify_call=None,
    head_blobs: dict[str, str | None] | None = None,
) -> dict:
    """驗證非 G4 高風險審查紀錄，回傳每筆發現的有效 family 數、計入意見與問題清單。"""
    errs = [f"schema：{e.message} @ {'/'.join(map(str, e.path)) or '(root)'}"
            for e in sorted(_validator().iter_errors(record), key=str)]
    if errs:
        return {"valid": False, "errors": errs, "by_id": {}, "by_fingerprint": {}}

    verify_fn = verify_call or g4_review._default_verify_call
    calls = {} if call_records is None else call_records
    prov_cfg = vibesec_providers.load_config(ROOT)
    data_class = record["data_class"]
    prov_models = {p["provider"]: p.get("model") for p in record.get("providers") or []}
    by_id: dict[str, dict] = {}
    by_fp: dict[str, dict] = {}

    for item in record.get("findings") or []:
        fid = item["id"]
        fp = item.get("fingerprint")
        counted_fams: set[str] = set()
        counted_verdicts: list[str] = []
        opinion_issues: list[str] = []
        kept_opinions: list[dict] = []

        for op in item.get("opinions") or []:
            prov = op["provider"]
            model = op.get("model") if op.get("model") is not None else prov_models.get(prov)
            kept_opinions.append({
                "role": op["role"], "provider": prov, "family": op["family"],
                "model": model, "round": op["round"], "verdict": op["verdict"],
                "rationale": op.get("rationale"), "minority": bool(op.get("minority", False)),
            })
            # 1. 資料分級檢核（規則 7）
            if prov != SUBAGENT_PROVIDER:
                allowed, why = vibesec_providers.may_send(prov_cfg, prov, data_class)
                if not allowed:
                    opinion_issues.append(f"{prov} 不可接收 {data_class}（{why}），不計入 family")
                    continue
            # 2. 模型家族檢核（#573）
            fam, fam_why = g4_review.counted_family(cfg, prov, model)
            if not fam:
                opinion_issues.append(f"{prov}：{fam_why or '模型不符家族規則'}，不計入 family")
                continue
            # 3. 外部意見必須附有效的簽章呼叫紀錄（#321）且受審檔案 blob 未變（#361）
            if prov != SUBAGENT_PROVIDER:
                raw_ref = op.get("raw_ref")
                payload, call_err = g4_review._verify_call_envelope(raw_ref, calls, verify_fn)
                if call_err or not isinstance(payload, dict):
                    opinion_issues.append(f"{prov} 呼叫紀錄無效（{call_err}），不計入 family")
                    continue
                if payload.get("provider") != prov:
                    opinion_issues.append(f"{prov} 呼叫紀錄 provider 不符（{payload.get('provider')!r}），不計入 family")
                    continue
                if payload.get("data_class") != data_class:
                    opinion_issues.append(f"{prov} 呼叫紀錄 data_class 不符，不計入 family")
                    continue
                scope_files = (payload.get("scope") or {}).get("files") if isinstance(payload.get("scope"), dict) else None
                if head_blobs is not None and isinstance(scope_files, dict):
                    stale = [p for p, blob in scope_files.items() if head_blobs.get(p) != blob]
                    if stale:
                        opinion_issues.append(f"{prov} 受審檔案已變更（{', '.join(stale[:3])}），不計入 family")
                        continue
            counted_fams.add(fam)
            counted_verdicts.append(op["verdict"])

        enough = len(counted_fams) >= min_families
        unanimous = bool(counted_verdicts) and len(set(counted_verdicts)) == 1 and counted_verdicts[0] != "uncertain"
        entry = {
            "id": fid,
            "fingerprint": fp,
            "gate": item["gate"],
            "rule_id": item["rule_id"],
            "counted_families": sorted(counted_fams),
            "meets_min_families": enough,
            "unanimous": unanimous,
            "requires_human": (not enough) or (not unanimous),
            "opinions": kept_opinions,
            "issues": opinion_issues,
        }
        by_id[fid] = entry
        if fp:
            by_fp[fp] = entry

    return {"valid": True, "errors": [], "by_id": by_id, "by_fingerprint": by_fp}


def evaluate_project(record: dict, cfg: dict, **kwargs) -> dict:
    ev = evaluate(record, cfg, **kwargs)
    if ev["valid"] and (problem := g4_review.project_review_problem(record, cfg)):
        return {"valid": False, "errors": [problem], "by_id": {}, "by_fingerprint": {}}
    return ev


def apply_to_findings(
    findings: list[dict],
    eval_result: dict | None,
    *,
    min_families: int,
    rule_controls: dict[str, set[str]] | None,
) -> list[tuple[str, str, str]]:
    """將非 G4 高風險審查結果套用到 findings，回傳違規清單 [(gate, finding_id, reason), ...]。"""
    violations: list[tuple[str, str, str]] = []
    by_id = (eval_result or {}).get("by_id") or {}
    by_fp = (eval_result or {}).get("by_fingerprint") or {}
    rec_errors = (eval_result or {}).get("errors") or []

    for f in findings:
        gate = f.get("gate")
        if gate == "G4":
            continue   # G4 由 g4_review.py 獨立處理
        review = f.get("review") or {}
        if review.get("ruling_ref"):
            continue   # 已有核准人工裁決
        hr = review_risk.high_risk_reason(f["rule_id"], f["policy_tier"], rule_controls)
        if not hr:
            continue
        matched = by_id.get(f["id"]) or (by_fp.get(f["fingerprint"]) if f.get("fingerprint") else None)
        if rec_errors:
            f["validation_status"] = "pending"
            f["review"] = {**review, "opinions": review.get("opinions") or [], "requires_human": True}
            violations.append((gate, f["id"], f"非 G4 高風險審查紀錄無效（{'; '.join(rec_errors[:2])}），{f['id']} 維持 pending／requires_human"))
            continue
        if matched is None:
            f["validation_status"] = "pending"
            f["review"] = {**review, "opinions": review.get("opinions") or [], "requires_human": True}
            violations.append((gate, f["id"], f"高風險發現 {f['id']}（{hr}）缺少已提交的多模型審查紀錄（需 ≥ {min_families} 個 family，#467）"))
            continue
        f["review"] = {
            **review,
            "opinions": matched["opinions"],
            "requires_human": matched["requires_human"],
        }
        if not matched["meets_min_families"]:
            f["validation_status"] = "pending"
            why = f"；{'；'.join(matched['issues'][:2])}" if matched["issues"] else ""
            violations.append((
                gate,
                f["id"],
                f"高風險發現 {f['id']}（{hr}）有效審查 family 僅 {len(matched['counted_families'])} 個（需 ≥ {min_families}，#467）{why}",
            ))
    return violations


def trust_problems(records: dict[str, dict | None], pr_author: str, approvers: list[str],
                   *, contributors: set[str] | frozenset = frozenset(),
                   contributors_problem: str | None = None) -> list[str]:
    """沿用 g4_review.trust_cap 核對 reviews/high-risk/*.yaml 須由非作者於 head 上 approve（#467）。"""
    problems: list[str] = []
    for ref, rec in sorted(records.items()):
        if rec is None:
            problems.append(f"{ref}：無法解析")
            continue
        handle = (rec.get("recorded_by") or {}).get("handle", "")
        cap = g4_review.trust_cap(True, handle, pr_author, approvers, contributors, contributors_problem)
        if cap:
            problems.append(f"{ref}：{cap}")
    return problems


def selftest() -> list[str]:
    fails: list[str] = []
    cfg = g4_review.load_cfg(ROOT)
    good_call = {
        "provider": "openai-cloud",
        "data_class": "internal",
        "scope": {"files": {"app/main.py": "blob1"}},
        "opinion": {"verdict": "confirm"},
    }
    raw_bytes = json.dumps(good_call, sort_keys=True).encode("utf-8")
    calls = {"reviews/high-risk/calls/a.json": {"payload": good_call, "raw_bytes": raw_bytes, "signature": "ok"}}
    rec = {
        "review_version": 1,
        "commit": "a" * 40,
        "data_class": "internal",
        "reviewed_at": "2026-12-31T00:00:00Z",
        "providers": [
            {"provider": SUBAGENT_PROVIDER, "family": "anthropic", "model": "claude-sonnet-5-5", "state": "ran"},
            {"provider": "openai-cloud", "family": "openai", "model": "gpt-5.4", "state": "ran"},
        ],
        "findings": [{
            "id": "VS-20261231-12345678",
            "gate": "G3",
            "rule_id": "vibesec.g3.sql-string-concat",
            "opinions": [
                {"role": "appsec", "provider": SUBAGENT_PROVIDER, "family": "anthropic", "model": "claude-sonnet-5-5", "round": 1, "verdict": "confirm"},
                {"role": "appsec", "provider": "openai-cloud", "family": "openai", "model": "gpt-5.4", "round": 1, "verdict": "confirm", "raw_ref": "reviews/high-risk/calls/a.json"},
            ],
        }],
        "recorded_by": {"handle": "alice", "at": "2026-12-31T00:00:00Z"},
    }
    ev = evaluate(rec, cfg, call_records=calls, verify_call=lambda b, s: (s == "ok", "ok"), head_blobs={"app/main.py": "blob1"})
    if not ev["valid"] or not ev["by_id"]["VS-20261231-12345678"]["meets_min_families"]:
        fails.append(f"雙 family 有效紀錄應通過（得到 {ev}）")
    ev_stale = evaluate(rec, cfg, call_records=calls, verify_call=lambda b, s: (s == "ok", "ok"), head_blobs={"app/main.py": "blob2"})
    if ev_stale["by_id"]["VS-20261231-12345678"]["meets_min_families"]:
        fails.append("目標檔案 blob 已變更時不應計入外部 family")
    return fails


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        fs = selftest()
        for f in fs:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fs else f"失敗 {len(fs)} 項"))
        sys.exit(1 if fs else 0)
    sys.exit(0)
