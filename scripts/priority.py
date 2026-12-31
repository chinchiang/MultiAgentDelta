#!/usr/bin/env python3
"""VibeSec：發現的優先序 P0–P3 與 due_date（docs/10 §5 的確定性查表；#347）。

純函式，不讀檔、不碰 git：由 scripts/build_reports.py 對每筆發現呼叫，harness 不得改寫結果，程式給 null 的也不補。

  priority_for(finding, exposure, risk_class) -> (priority, notes)
  due_date(created_at, priority, sla_days) -> "YYYY-MM-DD" | None
  sla_days(cfg) -> (dict | None, problem | None)        vibesec.yaml 的 scoring.priority_sla_days
  exposure_of(threat_model) -> (exposure, note | None)  威脅模型的 system.exposure

用法：
  python3 scripts/priority.py selftest
"""
from __future__ import annotations
import datetime

PRIORITIES = ("P0", "P1", "P2", "P3")
EXPOSURES = ("public", "partner", "internal")
# 第 2 列：兩條祕密規則（gitleaks:* 經 cwe-map 的對照表對應到這兩條，sarif_gate.to_findings）。.env 的兩條規則不套用
SECRET_RULES = frozenset({"vibesec.g2.hardcoded-secret", "vibesec.g2.hardcoded-llm-key"})

# notes 的固定字樣（docs/10 §5 列出；改字樣要同步文件）
CANDIDATE_NOTE = "priority 為候選優先序（validation_status: pending），確認或駁回後改成正式的優先序或 null"
INCIDENT_NOTE = "人工裁決已確認入侵／外洩跡象（incident_confirmed），直接升為正式 P0（#473）"
SECRET_NOTE = "secret_live 未驗證，需人工確認是否為正式環境的有效高權限金鑰"
SECRET_LIVE_CONFIRMED_NOTE = "人工裁決已確認金鑰仍有效（secret_live: true），列為正式 P0（#544）"
SECRET_LIVE_FALSE_NOTE = "人工裁決已確認金鑰無效或已撤銷（secret_live: false），不列為 P0（#544）"
EXPOSURE_DEFAULT_NOTE = "exposure 未宣告，視為 public"
NO_SEVERITY_NOTE = "priority：severity 未知，無法查表，填 null（不猜測，#347）"


def exposure_of(threat_model) -> tuple[str, str | None]:
    """受驗樹威脅模型的 system.exposure。沒有威脅模型、沒有這個欄位或值不合法 → public（從嚴），附 notes 說明。"""
    system = threat_model.get("system") if isinstance(threat_model, dict) else None
    value = system.get("exposure") if isinstance(system, dict) else None
    if value in EXPOSURES:
        return value, None
    return "public", EXPOSURE_DEFAULT_NOTE


def sla_days(cfg) -> tuple[dict | None, str | None]:
    """vibesec.yaml 的 scoring.priority_sla_days：P0–P3 都要是非負整數。讀不到或不合法 → (None, 原因)，不套用預設值（規則 2）。"""
    scoring = cfg.get("scoring") if isinstance(cfg, dict) else None
    raw = scoring.get("priority_sla_days") if isinstance(scoring, dict) else None
    if not isinstance(raw, dict):
        return None, "vibesec.yaml 沒有 scoring.priority_sla_days"
    bad = [p for p in PRIORITIES
           if not (isinstance(raw.get(p), int) and not isinstance(raw.get(p), bool) and raw.get(p) >= 0)]
    extra = sorted(str(k) for k in raw if k not in PRIORITIES)
    if bad or extra:
        why = []
        if bad:
            why.append("、".join(bad) + " 缺席或不是非負整數")
        if extra:
            why.append("多出 " + "、".join(extra))
        return None, "vibesec.yaml scoring.priority_sla_days 不合法（" + "；".join(why) + "）"
    return {p: raw[p] for p in PRIORITIES}, None


def priority_for(finding: dict, exposure: str, risk_class: str | None) -> tuple[str | None, list[str]]:
    """docs/10 §5 的查表：由上往下，第一個符合的列決定 priority。
    finding 只讀 validation_status、severity、kev、rule_id、location.kind、review.incident_confirmed；
    exposure 是 exposure_of 的結果；risk_class 是 review_risk.risk_class 的分類（authorization／release_trust／None），
    不在這裡另寫一份清單。"""
    status, sev = finding.get("validation_status"), finding.get("severity")
    kind = (finding.get("location") or {}).get("kind")
    incident = (finding.get("review") or {}).get("incident_confirmed") is True
    pending = status == "pending"
    cand = [CANDIDATE_NOTE] if pending else []
    if status == "refuted":                                                        # 1
        return None, []
    if status == "confirmed" and incident:                                         # 2（人工確認入侵／外洩，只升不降，#473）
        return "P0", [INCIDENT_NOTE]
    prefix_notes: list[str] = []
    if finding.get("rule_id") in SECRET_RULES:                                     # 3（#544：依 secret_live 分流）
        sl = finding.get("secret_live")
        if sl is True and status == "confirmed":
            return "P0", [SECRET_LIVE_CONFIRMED_NOTE]
        if sl is False:
            prefix_notes.append(SECRET_LIVE_FALSE_NOTE)
        else:
            return "P0", [SECRET_NOTE] + cand
    if finding.get("kev") is True and exposure in ("public", "partner"):          # 4
        return "P1", prefix_notes + cand
    if status == "confirmed" and sev in ("critical", "high"):                     # 5
        return "P1", prefix_notes
    if status == "confirmed" and risk_class in ("authorization", "release_trust"):  # 6
        return "P1", prefix_notes
    if pending and sev in ("critical", "high"):                                    # 7
        return "P1", prefix_notes + cand
    if status == "confirmed" and sev == "medium":                                  # 8
        return "P2", prefix_notes
    if pending and sev == "medium":                                                # 9
        return "P2", prefix_notes + cand
    if sev in ("low", "info") or kind == "architecture":                           # 10
        return "P3", prefix_notes + cand
    return None, prefix_notes + [NO_SEVERITY_NOTE]                                 # 11


def due_date(created_at: str, priority: str | None, sla: dict | None) -> str | None:
    """created_at 的 UTC 日期 + priority_sla_days[priority]；priority 或 SLA 是 None → None。候選與已確認用同一個公式。"""
    if priority is None or sla is None:
        return None
    t = datetime.datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError(f"created_at 沒有時區：{created_at!r}")
    day = t.astimezone(datetime.timezone.utc).date()
    return (day + datetime.timedelta(days=sla[priority])).isoformat()


def selftest() -> list[str]:
    fails: list[str] = []
    f = lambda **kw: {"validation_status": "pending", "severity": None, "kev": None, "rule_id": "r", "location": {"kind": "code"}, **kw}
    cases = [
        ("refuted 的祕密 → null", f(validation_status="refuted", rule_id="vibesec.g2.hardcoded-secret"), "public", None, None),
        ("refuted 且 incident_confirmed → 仍為 null", f(validation_status="refuted", review={"incident_confirmed": True}), "internal", None, None),
        ("confirmed 且 incident_confirmed → 正式 P0", f(validation_status="confirmed", severity="low", review={"incident_confirmed": True}), "internal", None, "P0"),
        ("pending 且 incident_confirmed → 不升為正式 P0", f(severity="low", review={"incident_confirmed": True}), "internal", None, "P3"),
        ("pending 的祕密 → P0", f(rule_id="vibesec.g2.hardcoded-secret"), "public", None, "P0"),
        ("env-committed 不是 P0", f(rule_id="vibesec.g2.env-committed", severity="high"), "public", None, "P1"),
        ("KEV public → P1", f(kev=True, severity="low"), "public", None, "P1"),
        ("KEV internal → 往下查", f(kev=True, severity="low"), "internal", None, "P3"),
        ("confirmed high → P1", f(validation_status="confirmed", severity="high"), "internal", None, "P1"),
        ("confirmed 授權類 → P1", f(validation_status="confirmed", severity="low"), "internal", "authorization", "P1"),
        ("pending 授權類 low → P3", f(severity="low"), "internal", "authorization", "P3"),
        ("pending medium → P2", f(severity="medium"), "internal", None, "P2"),
        ("架構 confirmed high → P1", f(validation_status="confirmed", severity="high", location={"kind": "architecture"}), "public", None, "P1"),
        ("架構 severity null → P3", f(location={"kind": "architecture"}), "public", None, "P3"),
        ("severity null → null", f(), "public", None, None),
    ]
    for name, fin, exp, rc, want in cases:
        got, _ = priority_for(fin, exp, rc)
        if got != want:
            fails.append(f"{name}：得到 {got!r}，應為 {want!r}")
    sla = {"P0": 0, "P1": 7, "P2": 30, "P3": 90}
    if due_date("2026-12-03T23:30:00-05:00", "P1", sla) != "2026-12-11":   # UTC 日期是 12-04
        fails.append("due_date 應以 created_at 的 UTC 日期計算")
    if due_date("2026-12-03T00:00:00+00:00", None, sla) is not None or due_date("2026-12-03T00:00:00+00:00", "P1", None) is not None:
        fails.append("priority 或 SLA 是 None → due_date 是 None")
    if sla_days({"scoring": {"priority_sla_days": sla}}) != (sla, None):
        fails.append("合法的 priority_sla_days 應照讀")
    for bad in ({}, {"scoring": {"priority_sla_days": {**sla, "P2": "30"}}}, {"scoring": {"priority_sla_days": {**sla, "P4": 1}}},
                {"scoring": {"priority_sla_days": {**sla, "P3": True}}}):
        if sla_days(bad)[0] is not None:
            fails.append(f"不合法的 priority_sla_days 應拒絕：{bad}")
    if exposure_of({"system": {"exposure": "internal"}}) != ("internal", None) or exposure_of(None) != ("public", EXPOSURE_DEFAULT_NOTE):
        fails.append("exposure_of：合法值照讀，缺席 → public 並附說明")
    return fails


if __name__ == "__main__":
    import sys
    if sys.argv[1:2] == ["selftest"]:
        _fails = selftest()
        for _f in _fails:
            print(f"FAIL {_f}")
        print("selftest 通過" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        sys.exit(1 if _fails else 0)
    print(__doc__)
    sys.exit(2)
