#!/usr/bin/env python3
"""三組比較（docs/12 §三）的評分：讀 prepare_comparison.py 的 plan.json、收集到的 review_provider.py 輸出與 answer-key.json。

  python3 scripts/compare_reviews.py --dir reports/comparison/run-01 [--key <answer-key.json>] \\
      [--rulings rulings.json] [--out reports/comparison/run-01/comparison.json]
  python3 scripts/compare_reviews.py selftest

規則：
  - 每次 call 的 state 照實計數：ran／missing／timeout／error／refused。輸出檔不存在 = missing（未收集）；
    不是 JSON、state 不明、provider／role／data_class 與計畫不符、ran 但 verdict 不合法 = error。
  - 只有 ran 的意見參與判定。任一 agent 沒有 ran → 該組該案例記 incomplete，不算對、也不算 clear（incomplete ≠ pass，規則 2）。
  - verdict 對應：confirm = flag、refute = clear、uncertain = 未判定。多代理組全部 ran 且一致才有結論；
    不一致或有 uncertain → requires_human，保留每個意見與少數意見，不多數決（規則 6）。
    --rulings 可提供人工裁決 {"<組>/<packet_id>": "flag"|"clear"}，來源標 human。
  - 每組列兩套數字（#577）：
      pre_ruling    裁決前，只算模型自己的結論。交人工的案例（分歧、uncertain）留在分母：正例交人工不算抓到，
                    recall = TP／（TP＋FN＋交人工的正例），所以不會只在「剛好一致」的案例上計算。三組之間只比這一套（vs_single）。
      after_ruling  裁決後（含人工裁決），只以有結論的案例計算，並列出其中幾筆結論是人下的。人工裁決只會修正有分歧的組，
                    單模型組沒有分歧、錯誤不會被修正，所以這一套不能跨組比較。
    human 列出交人工的案例數（已裁決／未裁決）＝人工成本的件數；時間與費用由人另外記錄，不在此補造。
  - 新增有效發現（additional_valid_vs_single）：A 沒抓到的正例，該組由模型自己（不靠人工裁決）得到 flag 結論，
    記給判 flag、而且不是 A 組原班（同一 provider／角色）的 agent。判了 flag 但要靠人工裁決才成立的，另列
    flagged_but_needed_human，不計入。
  - 各項附 Wilson 95% 區間與分母；另列 coverage（有結論／全部）。
  - 不做綜合分數；不讀模型自評信心（規則 4）。三組有任一 call 不是 ran 或有未裁決分歧 → 狀態不是 complete，不宣稱增益。
離開碼：0 complete；2 incomplete 或 pending_human；4 參數或輸入檔錯誤。
"""
from __future__ import annotations
import argparse, hashlib, json, math, pathlib, sys, tempfile

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import review_risk  # noqa: E402

STATES = ("ran", "missing", "timeout", "error", "refused")
VERDICT = {"confirm": "flag", "refute": "clear", "uncertain": "uncertain"}
ACCEPTANCE_THRESHOLDS = {
    "precision_min": 0.80,
    "recall_delta_min": 0.10,
    "high_risk_recall_delta_min": 0.0,
}


def wilson(k: int, n: int):
    if not n: return None
    z = 1.96; p = k / n; d = 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(mid - half, 4), round(mid + half, 4)]


def paired_diff_ci(n10: int, n01: int, n: int) -> list[float] | None:
    """Agresti-Min (2005) '+2' 配對比例差 95% 信賴區間（對四格各加 0.5，避免小樣本零寬度區間誤判 pass）。"""
    if n <= 0:
        return None
    z = 1.96
    n_adj = n + 2.0
    p10 = (n10 + 0.5) / n_adj
    p01 = (n01 + 0.5) / n_adj
    d_adj = p10 - p01
    se = math.sqrt(max(0.0, (p10 + p01 - d_adj * d_adj) / n_adj))
    return [round(max(-1.0, d_adj - z * se), 4), round(min(1.0, d_adj + z * se), 4)]


def _judge_interval(ci: list[float] | None, threshold: float, n: int) -> str:
    if ci is None or n <= 0:
        return "inconclusive"
    if ci[0] >= threshold:
        return "pass"
    if ci[1] < threshold:
        return "fail"
    return "inconclusive"


def _blocking_rules(policy_path: pathlib.Path = REPO_ROOT / "config/policy/blocking-policy.yaml") -> set[str] | None:
    try:
        import yaml
        pol = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    except (ImportError, OSError, Exception):
        return None
    out = {r.get("rule_id") for r in pol.get("blocking") or [] if isinstance(r, dict) and r.get("rule_id")}
    for tier_cfg in (pol.get("tier_overrides") or {}).values():
        out |= set((tier_cfg or {}).get("promote_to_blocking") or [])
    return out


def _classify_high_risk(case_meta: dict, controls_by_rule: dict[str, set[str]] | None,
                        blocking_rules: set[str] | None) -> tuple[bool | None, str | None]:
    """依 review_risk.py 唯一來源判斷評測案例是否為高風險（#371）。無法判斷回傳 (None, reason)。"""
    if isinstance(case_meta.get("high_risk"), bool):
        return case_meta["high_risk"], "explicit"
    rid = case_meta.get("rule_id")
    if not rid:
        return None, "answer-key 缺 rule_id，無法判斷高風險案例"
    tier = case_meta.get("policy_tier")
    if tier is None:
        if blocking_rules is None:
            return None, "answer-key 缺 policy_tier 且無法讀取 blocking-policy.yaml"
        tier = "blocking" if rid in blocking_rules else "advisory"
    reason = review_risk.high_risk_reason(str(rid), str(tier), controls_by_rule)
    return (reason is not None), reason


def _pre_ruling_caught(entry: dict) -> bool:
    """裁決前模型自己（一致且非人工裁決）判 flag。"""
    return entry.get("outcome") == "decided" and entry.get("source") != "human" and entry.get("decision") == "flag"


def evaluate_acceptance(status: str, arms: dict, per_case: dict, key_cases: dict,
                        controls_by_rule: dict[str, set[str]] | None = None,
                        blocking_rules: set[str] | None = None) -> dict:
    """docs/12 §四 驗收門檻程式判定（#371）：一律採裁決前（pre_ruling）與 95% 信賴區間，樣本不足或跨門檻記 inconclusive。"""
    if controls_by_rule is None:
        controls_by_rule = review_risk.rule_controls()
    if blocking_rules is None:
        blocking_rules = _blocking_rules()
    a_arm = arms.get("A")
    base_reason = None
    if status != "complete":
        base_reason = f"報告狀態為 {status}（非 complete），無法判定驗收門檻"
    elif a_arm is None:
        base_reason = "計畫缺少 A 組（單模型），無法比較"
    elif a_arm["outcomes"]["incomplete"]:
        base_reason = "A 組有 incomplete 案例，無法比較"

    pos_pids = sorted(pid for pid, meta in key_cases.items() if meta.get("should_flag") and pid in per_case)
    hr_pids: list[str] = []
    hr_unknown_reason: str | None = None
    for pid in pos_pids:
        is_hr, why = _classify_high_risk(key_cases[pid], controls_by_rule, blocking_rules)
        if is_hr is None:
            hr_unknown_reason = why
            break
        if is_hr:
            hr_pids.append(pid)

    arm_results = {}
    for arm in sorted(arms):
        if arm == "A":
            continue
        v = arms[arm]
        arm_reason = base_reason
        if arm_reason is None and v["outcomes"]["incomplete"]:
            arm_reason = f"{arm} 組有 incomplete 案例，分母不同"
        elif arm_reason is None and (a_arm["pre_ruling"]["recall_n"] != v["pre_ruling"]["recall_n"] or not v["pre_ruling"]["recall_n"]):
            arm_reason = "與 A 組裁決前召回率分母不同或為 0"

        if arm_reason is not None:
            arm_results[arm] = {
                "overall": "inconclusive",
                "checks": {
                    k: {"status": "inconclusive", "threshold": t, "value": None, "n": 0, "ci_95": None, "note": arm_reason}
                    for k, t in (("precision", ACCEPTANCE_THRESHOLDS["precision_min"]),
                                 ("overall_recall_delta", ACCEPTANCE_THRESHOLDS["recall_delta_min"]),
                                 ("high_risk_recall_delta", ACCEPTANCE_THRESHOLDS["high_risk_recall_delta_min"]))
                },
            }
            continue

        # 1. 最終發現精確率 ≥ 80%（Wilson 95% CI）
        pre = v["pre_ruling"]
        p_n = pre["precision_n"]
        p_ci = pre["precision_95_interval"]
        p_st = _judge_interval(p_ci, ACCEPTANCE_THRESHOLDS["precision_min"], p_n)
        precision_chk = {
            "status": p_st,
            "threshold": ACCEPTANCE_THRESHOLDS["precision_min"],
            "value": pre["precision"],
            "n": p_n,
            "ci_95": p_ci,
            "method": "wilson_95",
            "note": "分母為 0，無法判定" if not p_n else ("區間跨過門檻，樣本不足以判定" if p_st == "inconclusive" else "以 Wilson 95% 區間判定"),
        }

        # 2. 整體召回率較單模型 +10pp（配對比例差 Agresti-Min 95% CI）
        paired_pos = [pid for pid in pos_pids if "A" in per_case[pid] and arm in per_case[pid]]
        n_pos = len(paired_pos)
        n10 = sum(1 for pid in paired_pos if _pre_ruling_caught(per_case[pid][arm]) and not _pre_ruling_caught(per_case[pid]["A"]))
        n01 = sum(1 for pid in paired_pos if _pre_ruling_caught(per_case[pid]["A"]) and not _pre_ruling_caught(per_case[pid][arm]))
        r_val = round((n10 - n01) / n_pos, 4) if n_pos else None
        r_ci = paired_diff_ci(n10, n01, n_pos)
        r_st = _judge_interval(r_ci, ACCEPTANCE_THRESHOLDS["recall_delta_min"], n_pos)
        overall_recall_chk = {
            "status": r_st,
            "threshold": ACCEPTANCE_THRESHOLDS["recall_delta_min"],
            "value": r_val,
            "n": n_pos,
            "n10": n10,
            "n01": n01,
            "ci_95": r_ci,
            "method": "agresti_min_paired_95",
            "note": "無正例，無法判定" if not n_pos else ("區間跨過 +10pp 門檻，樣本不足以判定" if r_st == "inconclusive" else "以配對比例差 95% 區間判定"),
        }

        # 3. 高風險召回率 ≥ 單模型（配對比例差 Agresti-Min 95% CI）
        if hr_unknown_reason is not None:
            hr_chk = {
                "status": "inconclusive",
                "threshold": ACCEPTANCE_THRESHOLDS["high_risk_recall_delta_min"],
                "value": None,
                "n": 0,
                "ci_95": None,
                "method": "agresti_min_paired_95",
                "note": hr_unknown_reason,
            }
        else:
            paired_hr = [pid for pid in hr_pids if "A" in per_case[pid] and arm in per_case[pid]]
            hr_n = len(paired_hr)
            hr_n10 = sum(1 for pid in paired_hr if _pre_ruling_caught(per_case[pid][arm]) and not _pre_ruling_caught(per_case[pid]["A"]))
            hr_n01 = sum(1 for pid in paired_hr if _pre_ruling_caught(per_case[pid]["A"]) and not _pre_ruling_caught(per_case[pid][arm]))
            hr_arm_tp = sum(1 for pid in paired_hr if _pre_ruling_caught(per_case[pid][arm]))
            hr_a_tp = sum(1 for pid in paired_hr if _pre_ruling_caught(per_case[pid]["A"]))
            hr_val = round((hr_n10 - hr_n01) / hr_n, 4) if hr_n else None
            hr_ci = paired_diff_ci(hr_n10, hr_n01, hr_n)
            hr_st = _judge_interval(hr_ci, ACCEPTANCE_THRESHOLDS["high_risk_recall_delta_min"], hr_n)
            hr_chk = {
                "status": hr_st,
                "threshold": ACCEPTANCE_THRESHOLDS["high_risk_recall_delta_min"],
                "value": hr_val,
                "n": hr_n,
                "n10": hr_n10,
                "n01": hr_n01,
                "arm_recall": round(hr_arm_tp / hr_n, 4) if hr_n else None,
                "single_recall": round(hr_a_tp / hr_n, 4) if hr_n else None,
                "ci_95": hr_ci,
                "method": "agresti_min_paired_95",
                "note": "無高風險正例，無法判定" if not hr_n else ("區間跨過 0，樣本不足以判定" if hr_st == "inconclusive" else "以配對比例差 95% 區間判定"),
            }

        statuses = (precision_chk["status"], overall_recall_chk["status"], hr_chk["status"])
        overall = "fail" if "fail" in statuses else ("pass" if all(s == "pass" for s in statuses) else "inconclusive")
        arm_results[arm] = {
            "overall": overall,
            "checks": {
                "precision": precision_chk,
                "overall_recall_delta": overall_recall_chk,
                "high_risk_recall_delta": hr_chk,
            },
        }

    return {
        "thresholds": dict(ACCEPTANCE_THRESHOLDS),
        "comparable": base_reason is None,
        "reason": base_reason,
        "arms": arm_results,
    }


def read_output(call: dict, root: pathlib.Path) -> dict:
    """一次 call 的狀態與 verdict；只取 verdict，其餘意見內容（含任何信心欄位）不參與評分。"""
    path = root / call["out"]
    if not path.is_file(): return {"state": "missing", "note": "輸出檔不存在（未執行或未收集）"}
    try: res = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e: return {"state": "error", "note": f"輸出檔無法解析：{e}"[:200]}
    if not isinstance(res, dict) or res.get("state") not in STATES: return {"state": "error", "note": "輸出缺合法 state"}
    bad = [k for k in ("provider", "role", "data_class") if res.get(k) != call[k]]
    if bad: return {"state": "error", "note": f"輸出與計畫不符：{bad}（{[res.get(k) for k in bad]} ≠ {[call[k] for k in bad]}）"}
    if res["state"] != "ran": return {"state": res["state"], "note": res.get("note")}
    v = (res.get("opinion") or {}).get("verdict") if isinstance(res.get("opinion"), dict) else None
    if v not in VERDICT: return {"state": "error", "note": f"ran 但 verdict 不合法：{v!r}"}
    return {"state": "ran", "verdict": VERDICT[v], "model": res.get("model")}


def confusion(rows: list[tuple[bool, str]]) -> dict:
    tp = sum(1 for t, d in rows if t and d == "flag"); fn = sum(1 for t, d in rows if t and d == "clear")
    fp = sum(1 for t, d in rows if not t and d == "flag"); tn = sum(1 for t, d in rows if not t and d == "clear")
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None, "recall_n": tp + fn, "recall_95_interval": wilson(tp, tp + fn),
            "precision": round(tp / (tp + fp), 4) if tp + fp else None, "precision_n": tp + fp, "precision_95_interval": wilson(tp, tp + fp)}


def pre_ruling(rows: list[tuple[bool, str]]) -> dict:
    """裁決前的數字（#577）。rows 是 (should_flag, 模型自己的結論)，結論是 flag／clear／escalated（交人工：分歧或 uncertain）。
    交人工的案例留在分母：正例交人工不算模型抓到（也不算 FN，另列 escalated_positives）。只在有結論的案例上算召回率時，
    一個永遠回答 confirm 的第二模型會讓多代理組的召回率變成 1.0（分歧的案例都被排除了）。"""
    out = confusion([(t, d) for t, d in rows if d != "escalated"])
    esc_pos = sum(1 for t, d in rows if t and d == "escalated"); esc_neg = sum(1 for t, d in rows if not t and d == "escalated")
    n = out["TP"] + out["FN"] + esc_pos
    out.update(escalated_positives=esc_pos, escalated_negatives=esc_neg,
               recall=round(out["TP"] / n, 4) if n else None, recall_n=n, recall_95_interval=wilson(out["TP"], n))
    return out


def vs_single(arms: dict) -> dict:
    """各多代理組相對單模型組（A）的差，只用裁決前的數字（#577）。兩組都沒有 incomplete 案例、裁決前召回率的分母相同才比；
    否則差是 None 並寫明原因（不宣稱增益）。better_than_single：召回率較高、而且精確率沒有變差。"""
    out, a = {}, arms.get("A")
    for arm, v in sorted(arms.items()):
        if arm == "A": continue
        why = None
        if a is None: why = "計畫沒有 A 組（單模型）"
        elif a["outcomes"]["incomplete"] or v["outcomes"]["incomplete"]: why = "有 incomplete 的案例，兩組的分母不同"
        elif a["pre_ruling"]["recall_n"] != v["pre_ruling"]["recall_n"] or not v["pre_ruling"]["recall_n"]: why = "兩組裁決前召回率的分母不同或為 0"
        if why:
            out[arm] = {"recall_delta": None, "precision_delta": None, "better_than_single": None, "note": why + "，不比較"}; continue
        pa, pv = a["pre_ruling"], v["pre_ruling"]
        rd = round(pv["recall"] - pa["recall"], 4)
        pd = None if pa["precision"] is None or pv["precision"] is None else round(pv["precision"] - pa["precision"], 4)
        out[arm] = {"recall_delta": rd, "precision_delta": pd, "better_than_single": rd > 0 and pd is not None and pd >= 0,
                    "note": "裁決前（模型自己的結論）、分母相同；人工裁決後的數字不在此比較"}
    return out


def compare(plan: dict, key: dict, root: pathlib.Path, rulings: dict | None = None, plan_raw: bytes | None = None) -> dict:
    rulings, problems = rulings or {}, []
    if plan_raw is not None and hashlib.sha256(plan_raw).hexdigest() != key.get("plan_sha256"): problems.append("plan.json 與 answer-key.json 的 plan_sha256 不符")
    truth = {pid: v["should_flag"] for pid, v in (key.get("cases") or {}).items()}
    for pid, v in (key.get("cases") or {}).items():
        p = root / "packets" / f"{pid}.json"
        if p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() != v.get("packet_sha256"): problems.append(f"{pid} 審查包指紋與 answer-key 不符")
    calls = plan.get("calls") or []
    unknown = sorted({c["packet_id"] for c in calls} - set(truth))
    if unknown: problems.append(f"計畫中有 {len(unknown)} 個 packet 不在 answer-key")
    for k, v in rulings.items():
        if v not in ("flag", "clear"): problems.append(f"人工裁決 {k} 必須是 flag／clear，目前 {v!r}")
    got = {(c["arm"], c["packet_id"], c["agent"]): {**read_output(c, root), "provider": c["provider"], "family": c["family"]} for c in calls}
    arms, per_case = {}, {}
    for arm in sorted(plan.get("arms") or {}):
        agents = [a["agent"] for a in plan["arms"][arm]["agents"]]
        pids = sorted({c["packet_id"] for c in calls if c["arm"] == arm and c["packet_id"] in truth})
        states = {s: 0 for s in STATES}; outcome = {"decided": 0, "incomplete": 0, "uncertain": 0, "requires_human": 0}
        rows, model_rows, disputes, unanimous, pairs, pair_agree, escalated, ruled = [], [], [], 0, 0, 0, 0, 0
        agent_rows = {a: [] for a in agents}
        for pid in pids:
            ops = {a: got.get((arm, pid, a), {"state": "missing", "note": "計畫缺此 call"}) for a in agents}
            for o in ops.values(): states[o["state"]] += 1
            ran = {a: o for a, o in ops.items() if o["state"] == "ran"}
            for a, o in ran.items():
                if o["verdict"] != "uncertain": agent_rows[a].append((truth[pid], o["verdict"]))
            entry = {"opinions": {a: {"state": o["state"], "verdict": o.get("verdict"), "provider": o["provider"], "family": o["family"],
                                      **({"note": o["note"]} if o.get("note") else {})} for a, o in ops.items()}}
            if len(ran) < len(agents):
                entry["outcome"] = "incomplete"; outcome["incomplete"] += 1
            else:
                vs = [o["verdict"] for o in ran.values()]
                if len(vs) > 1:
                    for i in range(len(vs)):
                        for j in range(i + 1, len(vs)): pairs += 1; pair_agree += vs[i] == vs[j]
                    unanimous += len(set(vs)) == 1
                if len(set(vs)) == 1 and vs[0] != "uncertain":
                    entry.update(outcome="decided", decision=vs[0], source="unanimous" if len(vs) > 1 else "single")
                    model_rows.append((truth[pid], vs[0]))
                else:
                    escalated += 1; model_rows.append((truth[pid], "escalated"))   # 模型自己沒有結論：交人工（#577）
                    kind = "uncertain" if len(vs) == 1 else "requires_human"
                    counts = {v: vs.count(v) for v in set(vs)}
                    entry.update(outcome=kind, requires_human=True,
                                 minority=sorted(a for a, o in ran.items() if counts[o["verdict"]] < max(counts.values())))
                    r = rulings.get(f"{arm}/{pid}")
                    if r in ("flag", "clear"): entry.update(outcome="decided", decision=r, source="human"); ruled += 1
                    else: outcome[kind] += 1; disputes.append(pid)
                if entry["outcome"] == "decided": outcome["decided"] += 1; rows.append((truth[pid], entry["decision"]))
            per_case.setdefault(pid, {})[arm] = entry
        arms[arm] = {"label": plan["arms"][arm].get("label"), "families": plan["arms"][arm].get("families"), "packets": len(pids),
                     "call_states": states, "outcomes": outcome, "coverage": round(outcome["decided"] / len(pids), 4) if pids else None,
                     "pre_ruling": pre_ruling(model_rows),
                     "after_ruling": {**confusion(rows), "human_decisions": ruled,
                                      "note": "含人工裁決，只以有結論的案例計算；人工裁決只修正有分歧的組，不能跨組比較（#577）"},
                     "human": {"requires_human": escalated, "ruled": ruled, "unresolved": escalated - ruled},
                     "agreement": None if len(agents) < 2 else {"unanimous_rate": round(unanimous / max(1, len(pids) - outcome["incomplete"]), 4)
                                                                if len(pids) > outcome["incomplete"] else None,
                                                                "pairwise_rate": round(pair_agree / pairs, 4) if pairs else None, "pairs": pairs},
                     "per_agent": {x["agent"]: {"provider": x["provider"], "role": x["role"], **confusion(agent_rows[x["agent"]])} for x in plan["arms"][arm]["agents"]},
                     "unresolved": disputes}
    # 共同漏報：三組都有結論且都判 clear 的正例。
    # 每個 agent 的新增有效發現（#577）：A 沒抓到（clear／uncertain）的正例，該組由模型自己得到 flag 結論（一致，不是人工裁決），
    # 記給判 flag、而且不是 A 組原班（同一 provider／角色）的 agent——A 組原班再跑一次不是「新的模型帶來的發現」。
    # 以前只要該 agent 判 flag 就算：永遠回答 confirm 的模型，A 每漏一個正例就被記一筆。
    # 判了 flag、但該組要靠人工裁決（或還沒裁決）才有結論的，另列 needed_human，不計入。
    decided_all = [pid for pid, e in per_case.items() if set(e) == set(arms) and all(x["outcome"] == "decided" for x in e.values())]
    common_fn = sorted(pid for pid in decided_all if truth[pid] and all(x["decision"] == "clear" for x in per_case[pid].values()))
    baseline = {(x.get("provider"), x.get("role")) for x in ((plan.get("arms") or {}).get("A") or {}).get("agents") or []}
    same_as_single = {x["agent"] for arm, v in (plan.get("arms") or {}).items() if arm != "A" for x in v.get("agents") or []
                      if (x.get("provider"), x.get("role")) in baseline}
    additional, needed_human = {}, {}
    for pid, e in per_case.items():
        a = e.get("A")
        if not truth[pid] or a is None or a["outcome"] == "incomplete" or a.get("decision") == "flag": continue
        for arm, x in e.items():
            if arm == "A": continue
            by_models = x["outcome"] == "decided" and x.get("source") != "human" and x.get("decision") == "flag"
            for ag, o in x["opinions"].items():
                if o["verdict"] != "flag" or ag in same_as_single: continue
                (additional if by_models else needed_human).setdefault(ag, []).append(pid)
    not_ran = sum(v["call_states"][s] for v in arms.values() for s in STATES if s != "ran")
    pending = sum(len(v["unresolved"]) for v in arms.values())
    if not_ran: problems.append(f"{not_ran} 次 call 不是 ran（見 call_states）")
    status = "incomplete" if problems or not arms else ("pending_human" if pending else "complete")
    case_ids = {pid: key["cases"][pid]["case_id"] for pid in per_case if pid in key.get("cases", {})}
    acceptance = evaluate_acceptance(status, arms, per_case, key.get("cases") or {})
    return {"status": status, "problems": problems, "arms": arms, "common_false_negatives": [case_ids[p] for p in common_fn],
            "vs_single": vs_single(arms),
            "acceptance": acceptance,
            "additional_valid_vs_single": {ag: sorted(case_ids[p] for p in v) for ag, v in sorted(additional.items())},
            "flagged_but_needed_human": {ag: sorted(case_ids[p] for p in v) for ag, v in sorted(needed_human.items())},
            "cases": {case_ids.get(pid, pid): {"packet_id": pid, "should_flag": truth.get(pid), **e} for pid, e in sorted(per_case.items())},
            "dataset_sha256": key.get("dataset_sha256"), "split": key.get("split"), "data_class": plan.get("data_class"),
            "note": "各組分開列出，不做綜合分數；不讀模型自評信心。三組之間只比裁決前（pre_ruling）的數字，見 vs_single；"
                    "after_ruling 含人工裁決，不能跨組比較，人工成本的件數見各組的 human（#577）。只有三組 status=complete 且分母相同時才比較召回率；"
                    "合成 selftest 不是實驗結果。費用與人工確認時間另由人工紀錄，不在此補造。"}


# ------------------------------------------------------------------ selftest
def selftest() -> list[str]:
    import importlib.util
    spec = importlib.util.spec_from_file_location("prepare_comparison", pathlib.Path(__file__).with_name("prepare_comparison.py"))
    pc = importlib.util.module_from_spec(spec); spec.loader.exec_module(pc)
    cases, split, prov, arms = pc._fixture()
    cases = [c for c in cases if c["id"] in ("g3-sqli-pos-01", "g3-sqli-neg-01")] + \
            [{"id": "g3-cmdi-pos-01", "gate": "G3", "domain": "general_vulnerabilities", "title": "命令注入正例",
              "input": {"kind": "code", "snippet": "os.system('ping ' + h)"}, "expected": {"should_flag": True}, "held_out": True}]
    split = {"held_out": [c["id"] for c in cases]}
    r = pc.build(cases, split, prov, arms, "internal", "held_out", "00" * 16, pepper=b"k" * 40)   # 指紋金鑰注入（#329）
    plan, key, fails = r["plan"], r["key"], []
    pid = {v["case_id"]: p for p, v in key["cases"].items()}
    sq, neg, cm = pid["g3-sqli-pos-01"], pid["g3-sqli-neg-01"], pid["g3-cmdi-pos-01"]
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d) / "exp"; pc.write(r, root)
        def put(arm, p, agent, verdict=None, state="ran", **over):
            c = next(x for x in plan["calls"] if (x["arm"], x["packet_id"], x["agent"]) == (arm, p, agent))
            out = {"provider": c["provider"], "role": c["role"], "data_class": c["data_class"], "state": state, "model": "m",
                   "opinion": {"verdict": verdict, "rationale": "x", "cited_evidence": [], "confidence": 0.99} if verdict else None, **over}
            f = root / c["out"]; f.parent.mkdir(parents=True, exist_ok=True); f.write_text(json.dumps(out))
        # 全部 ran：A 漏 cmdi；B 一致；C 兩個 agent 都抓到
        for p, v in ((sq, "confirm"), (neg, "refute"), (cm, "refute")): put("A", p, "A1", v)
        for p, v in ((sq, "confirm"), (neg, "refute"), (cm, "refute")): put("B", p, "B1", v); put("B", p, "B2", v)
        for p, v in ((sq, "confirm"), (neg, "refute"), (cm, "confirm")): put("C", p, "C1", v); put("C", p, "C2", v)
        raw = (root / "plan.json").read_bytes()
        rep = compare(plan, key, root, plan_raw=raw)
        if rep["status"] != "complete": fails.append(f"全部 ran 且一致應為 complete：{rep['status']} {rep['problems']}")
        pre = lambda rep, arm: rep["arms"][arm]["pre_ruling"]       # 裁決前：模型自己的結論，交人工的案例留在分母（#577）
        post = lambda rep, arm: rep["arms"][arm]["after_ruling"]    # 裁決後：含人工裁決，只算有結論的案例
        if (pre(rep, "A")["recall"], pre(rep, "A")["precision"], pre(rep, "C")["recall"]) != (0.5, 1.0, 1.0): fails.append(f"recall／precision：{rep['arms']}")
        if pre(rep, "A")["recall_n"] != 2 or rep["arms"]["B"]["agreement"]["pairwise_rate"] != 1.0: fails.append("分母與一致率")
        if any(pre(rep, a) != {**{k: v for k, v in post(rep, a).items() if k not in ("human_decisions", "note")},
                               "escalated_positives": 0, "escalated_negatives": 0} or post(rep, a)["human_decisions"] != 0 for a in "ABC"):
            fails.append(f"沒有交人工的案例時，裁決前與裁決後的數字相同：{rep['arms']}")
        # 新增有效發現只記給不是 A 組原班的 agent：C1 與 A1 是同一個 provider／角色（fixture：A=a1、C=a1＋b1）
        if rep["common_false_negatives"] != [] or rep["additional_valid_vs_single"] != {"C2": ["g3-cmdi-pos-01"]} or rep["flagged_but_needed_human"] != {}:
            fails.append(f"共同漏報／新增有效發現：{rep['common_false_negatives']} {rep['additional_valid_vs_single']} {rep['flagged_but_needed_human']}")
        if (rep["vs_single"]["C"]["recall_delta"], rep["vs_single"]["C"]["better_than_single"], rep["vs_single"]["B"]["better_than_single"]) != (0.5, True, False):
            fails.append(f"相對單模型組（裁決前）：{rep['vs_single']}")
        if "confidence" in json.dumps(rep): fails.append("報告不得帶出模型自評信心")
        # 分歧：不多數決、保留少數意見；人工裁決後才有結論
        put("C", cm, "C2", "refute")
        rep = compare(plan, key, root)
        e = rep["cases"]["g3-cmdi-pos-01"]["C"]
        if rep["status"] != "pending_human" or e["outcome"] != "requires_human" or not e.get("requires_human") or post(rep, "C")["recall_n"] != 1:
            fails.append(f"分歧應 requires_human 且不計分：{rep['status']} {e}")
        # 裁決前（#577）：分歧的正例留在分母、不算抓到；人工成本另列；判了 flag 但要靠人工的另列、不算新增有效發現
        if (pre(rep, "C")["recall"], pre(rep, "C")["recall_n"], pre(rep, "C")["escalated_positives"]) != (0.5, 2, 1) \
                or rep["arms"]["C"]["human"] != {"requires_human": 1, "ruled": 0, "unresolved": 1} \
                or rep["additional_valid_vs_single"] != {} or rep["flagged_but_needed_human"] != {}:
            fails.append(f"分歧的案例：裁決前留在分母、另列人工件數、不算新增有效發現：{rep['arms']['C']} {rep['additional_valid_vs_single']} {rep['flagged_but_needed_human']}")
        if set(e["opinions"]) != {"C1", "C2"} or e["opinions"]["C2"]["verdict"] != "clear": fails.append(f"兩個意見都要保留：{e}")
        rep = compare(plan, key, root, rulings={f"C/{cm}": "flag"})
        if rep["status"] != "complete" or rep["cases"]["g3-cmdi-pos-01"]["C"]["source"] != "human": fails.append("人工裁決後應有結論，來源 human")
        # 人工裁決只改裁決後的數字：裁決前 C 與 A 相同（0.5），不因為人把分歧裁成 flag 而顯示優於單模型
        if (pre(rep, "C")["recall"], post(rep, "C")["recall"], post(rep, "C")["human_decisions"]) != (0.5, 1.0, 1) \
                or rep["arms"]["C"]["human"] != {"requires_human": 1, "ruled": 1, "unresolved": 0} \
                or rep["vs_single"]["C"]["better_than_single"] is not False or rep["additional_valid_vs_single"] != {}:
            fails.append(f"人工裁決不得計入裁決前的數字與新增有效發現：{rep['arms']['C']} {rep['vs_single']} {rep['additional_valid_vs_single']}")
        put("A", cm, "A1", "uncertain"); rep = compare(plan, key, root)
        if rep["arms"]["A"]["outcomes"]["uncertain"] != 1 or pre(rep, "A")["FN"] != 0 or post(rep, "A")["FN"] != 0 \
                or pre(rep, "A")["escalated_positives"] != 1 or rep["arms"]["A"]["human"]["requires_human"] != 1:
            fails.append("uncertain 不算 clear／FN，列為交人工")
        put("A", cm, "A1", "refute")
        # missing／timeout／error／refused：照實計數，不算對、不算 negative
        (root / next(x["out"] for x in plan["calls"] if (x["arm"], x["packet_id"], x["agent"]) == ("B", neg, "B2"))).unlink()
        put("B", sq, "B1", state="timeout"); put("C", neg, "C1", state="refused", note="no provider allowed")
        put("C", sq, "C1", "confirm", provider="other")   # provider 與計畫不符
        put("A", sq, "A1", state="error")
        rep = compare(plan, key, root, rulings={f"C/{cm}": "flag"})
        st = {a: rep["arms"][a]["call_states"] for a in "ABC"}
        if rep["status"] != "incomplete" or st["B"]["missing"] != 1 or st["B"]["timeout"] != 1 or st["C"]["refused"] != 1 or st["C"]["error"] != 1 or st["A"]["error"] != 1:
            fails.append(f"狀態計數：{rep['status']} {st}")
        b = rep["arms"]["B"]
        if b["outcomes"]["incomplete"] != 2 or any((x["TN"], x["TP"], x["recall_n"]) != (0, 0, 1) for x in (b["pre_ruling"], b["after_ruling"])):
            fails.append(f"缺意見不得算 TP／TN：{b}")
        if any((x["TP"], x["recall_n"]) != (0, 1) for x in (pre(rep, "A"), post(rep, "A"))): fails.append("error 不得算對")
        if rep["vs_single"]["C"]["better_than_single"] is not None or "分母" not in rep["vs_single"]["C"]["note"]:
            fails.append(f"有 incomplete 的案例時不比較：{rep['vs_single']}")
        # 竄改：審查包或計畫指紋不符 → incomplete
        (root / "packets" / f"{neg}.json").write_text("{}")
        if not any("指紋" in p for p in compare(plan, key, root, plan_raw=raw + b" ")["problems"]): fails.append("指紋不符要列為問題")
        (root / next(x["out"] for x in plan["calls"] if x["agent"] == "A1" and x["packet_id"] == neg)).write_text("not json")
        if compare(plan, key, root)["cases"]["g3-sqli-neg-01"]["A"]["opinions"]["A1"]["state"] != "error": fails.append("無法解析的輸出應為 error")
    if wilson(0, 0) is not None or wilson(5, 5)[1] != 1.0: fails.append("wilson 區間")
    return fails


def main(argv: list[str]) -> int:
    if argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="三組比較評分（不呼叫模型）")
    ap.add_argument("--dir", required=True, type=pathlib.Path, help="prepare_comparison.py 的 --out 目錄")
    ap.add_argument("--key", type=pathlib.Path, help="answer-key.json；預設 <dir>/answer-key.json")
    ap.add_argument("--rulings", type=pathlib.Path, help='人工裁決 JSON：{"<組>/<packet_id>": "flag"|"clear"}')
    ap.add_argument("--out", type=pathlib.Path, help="報告 JSON；預設 <dir>/comparison.json")
    a = ap.parse_args(argv[1:])
    try:
        raw = (a.dir / "plan.json").read_bytes()
        rep = compare(json.loads(raw), json.loads((a.key or a.dir / "answer-key.json").read_text(encoding="utf-8")), a.dir,
                      json.loads(a.rulings.read_text(encoding="utf-8")) if a.rulings else None, raw)
    except (OSError, ValueError, KeyError) as e:
        print(f"錯誤：{e}", file=sys.stderr); return 4
    out = a.out or a.dir / "comparison.json"
    out.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for arm, v in rep["arms"].items():
        pre, post, h = v["pre_ruling"], v["after_ruling"], v["human"]
        print(f"{arm} {v['label']}: states={v['call_states']} outcomes={v['outcomes']}\n"
              f"    裁決前 recall={pre['recall']}（n={pre['recall_n']}） precision={pre['precision']}（n={pre['precision_n']}）"
              f" 交人工 {h['requires_human']} 件（已裁決 {h['ruled']}、未裁決 {h['unresolved']}）\n"
              f"    裁決後 recall={post['recall']}（n={post['recall_n']}） precision={post['precision']}（n={post['precision_n']}）"
              f"，其中 {post['human_decisions']} 件的結論是人下的（不能跨組比較）")
    for arm, x in rep["vs_single"].items():
        print(f"{arm} 相對 A（裁決前）: recall {x['recall_delta']}、precision {x['precision_delta']}、優於單模型={x['better_than_single']}（{x['note']}）")
    acc = rep.get("acceptance") or {}
    for arm, res in (acc.get("arms") or {}).items():
        c = res["checks"]
        print(f"{arm} 驗收門檻（docs/12 §四）: overall={res['overall']} "
              f"[precision={c['precision']['status']}({c['precision']['value']}, n={c['precision']['n']}, ci={c['precision']['ci_95']}), "
              f"recall_delta={c['overall_recall_delta']['status']}({c['overall_recall_delta']['value']}, n={c['overall_recall_delta']['n']}, ci={c['overall_recall_delta']['ci_95']}), "
              f"high_risk={c['high_risk_recall_delta']['status']}({c['high_risk_recall_delta']['value']}, n={c['high_risk_recall_delta']['n']}, ci={c['high_risk_recall_delta']['ci_95']})]")
    print(f"status={rep['status']}" + "".join(f"\n  - {p}" for p in rep["problems"]) + f" → {out}")
    return 0 if rep["status"] == "complete" else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
