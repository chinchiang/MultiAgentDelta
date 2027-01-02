"""以受信任案例解釋完整評測差異。任何差異都要複核，不能據此放行。"""
import argparse
from pathlib import Path
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_evals
from report_io import InvalidReport, emit, require, run_selftest

GAPS = {"untested", "incomplete"}


def expectations():
    try:
        return load_cases()
    except yaml.YAMLError as exc:
        raise InvalidReport("受信任案例無法解析") from exc


def load_cases():
    root = Path(__file__).resolve().parents[1] / "evals"
    cases = {}
    for path in (root / "cases").rglob("*.yaml"):
        case = yaml.safe_load(path.read_text(encoding="utf-8"))
        require(case["id"] == path.stem and path.stem not in cases, "案例識別碼不一致或重複")
        cases[path.stem] = case
    required = yaml.safe_load((root / "baseline.yaml").read_text(encoding="utf-8"))["executed"]
    require(required and set(required) <= cases.keys(), "基準案例缺失")
    return cases


def verify(row, case):
    exp = case["expected"]
    require(row["gate"] == case["gate"] and row["rule_id"] == exp.get("rule_id")
            and row["should_flag"] is exp["should_flag"] and type(exp["should_flag"]) is bool,
            "案例與受信任預期不一致")
    hits = row["hits"]
    require(isinstance(hits, list) and all(isinstance(v, str) for v in hits), "缺少命中資料")
    outcome = row["outcome"]
    if outcome in GAPS:
        return
    require(isinstance(row["runner"], str) and row["runner"], "缺少執行器")
    if exp.get("gate_status") is not None:
        require(outcome in {"STATUS_OK", "STATUS_WRONG"} and row["runner"] == "integration", "整合案例判定錯誤")
        return
    flagged = row["rule_id"] in hits
    actual = ("TP" if flagged else "FN") if row["should_flag"] else ("FP" if flagged else "TN")
    require(outcome == actual, "命中資料與判定矛盾")


def classify(a, b):
    if a == b:
        return "metadata"
    if b in GAPS:
        return "coverage_changed" if a in GAPS else "coverage_lost"
    if a in GAPS:
        return "coverage_restored"
    if a.startswith("STATUS"):
        return "status_changed"
    return "improvement" if b in {"TP", "TN"} else "regression"


def compare(before, after, trusted):
    try:
        old, new = (compare_evals.load(p)[0] for p in (before, after))
    except compare_evals.InputError as exc:
        raise InvalidReport("無法讀取完整的逐案評測") from exc
    require(old.keys() == trusted.keys(), "主線案例集合與受信任目錄不符")
    changes = []
    for cid in sorted(old):
        verify(old[cid], trusted[cid])
        if cid not in new:
            changes.append(dict(id=cid, kind="missing"))
            continue
        verify(new[cid], trusted[cid])
        a, b = old[cid], new[cid]
        if a != b:
            kind = classify(a["outcome"], b["outcome"])
            changes.append(dict(id=cid, kind=kind, before=a["outcome"], after=b["outcome"],
                                runner_changed=a["runner"] != b["runner"]))
    added = len(new.keys() - old.keys())
    result = dict(changes=changes, unverified_additions=added, different=bool(changes or added))
    if old.keys() - new.keys():
        result.update(status="incomplete", status_reason="分支缺少主線案例")
    return result


def selftest():
    return classify("FN", "TP") == "improvement" and classify("TP", "untested") == "coverage_lost"


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(run_selftest(selftest))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()
    sys.exit(emit(lambda: compare(args.before, args.after, expectations())))
