"""評測改善的獨立核准試算。只處理離線快照，永遠不授權合併。"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_delta
import g4_review
from report_io import emit, require, run_selftest


def proposal(context, before, after):
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", context["repository"]) and
            type(context["pr"]) is int and context["pr"] > 0, "缺少倉庫或 PR")
    require(all(re.fullmatch("[0-9a-f]{40}", context[k]) for k in ("base", "head"))
            and context["base"] != context["head"] and re.fullmatch("[0-9a-f]{64}", context["rules_sha256"]),
            "提交或規則雜湊無效")
    require(isinstance(context["contributors"], list) and context["contributors"]
            and all(isinstance(n, str) and n.strip() for n in [context["author"], *context["contributors"]]),
            "缺少作者或提交者")
    old, new = ({row["id"]: row for row in rows} for rows in (before, after))
    require(len(old) == len(before) == len(after) and old.keys() == new.keys(), "案例缺失、新增或重複")
    changes = []
    for name in sorted(old):
        a, b = old[name], new[name]
        if a == b:
            continue
        rule = a["rule_id"]
        require(rule and a["runner"] == "semgrep" and a["reason"] is None, "只試算完整的 Semgrep 判定")
        flag = a["should_flag"]
        require(type(flag) is bool and a["outcome"] == ("FN" if flag else "FP")
                and a["hits"] == ([] if flag else [rule])
                and b == dict(a, outcome="TP" if flag else "TN", hits=[rule] if flag else []),
                "只允許同一案例與規則的 FN 轉 TP 或 FP 轉 TN")
        changes.append(dict(id=name, rule=rule, before=a["outcome"], after=b["outcome"]))
    require(changes, "沒有可複核的差異")
    payload = json.dumps([context, old, new], sort_keys=True, separators=(",", ":")).encode()
    return dict(context=context, changes=changes, review_text="eval-draft " + hashlib.sha256(payload).hexdigest())


def preview(plan, reviews):
    c = plan["context"]
    # 內文不符的核准同樣會取代舊核准，不能直接從時間序列移除。
    events = [dict(r, state="CHANGES_REQUESTED")
              if r.get("state") == "APPROVED" and r.get("body") != plan["review_text"] else r
              for r in reviews]
    eligible = g4_review.approvers_on_head(events, c["author"], c["head"], set(c["contributors"]))
    return dict(status="incomplete", status_reason="未啟用。離線快照不具核准效力", can_merge=False,
                simulated_match=bool(eligible),
                changes=plan["changes"], review_text=plan["review_text"])


def run(args):
    cases = eval_delta.expectations()
    old, new = (read(p)["cases"] for p in (args.before, args.after))
    for rows in (old, new):
        require({r["id"] for r in rows} == cases.keys(), "案例與受信任目錄不符")
        for row in rows:
            eval_delta.verify(row, cases[row["id"]])
    return preview(proposal(read(args.context), old, new), read(args.reviews) if args.reviews else [])


def read(path):
    from release_inputs import read as strict_json
    return strict_json(path.read_bytes())


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(run_selftest(lambda: not preview(dict(context=dict(author="a", contributors=["a"], head="x"),
                                                       changes=[], review_text="draft"), [])["can_merge"]))
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("context", "before", "after"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--reviews", type=Path)
    sys.exit(emit(lambda: run(parser.parse_args())))
