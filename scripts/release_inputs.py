"""核對已驗證來源的發布檔案與獨立索引。只診斷輸入，不授權發布。"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cra_evidence import REQUIRED_GATES, COMMIT_RE
from gate_verdict import finalize
from g1_sbom import component_keys, SbomError

KINDS = (*REQUIRED_GATES, "sbom", "findings")


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


class EvidenceError(ValueError):
    """對外僅回報固定錯誤名稱。"""


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), "JSON 欄位重複")
    return dict(pairs)


def read(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def reject_constant(_):
    raise EvidenceError("無效的 JSON 數字")


def timestamp(value):
    when = datetime.fromisoformat(value)
    require(when.tzinfo is not None, "時間缺時區")
    return when.astimezone(timezone.utc)


def check(expected, index, directory, at):
    commit = expected["commit"]
    limit = expected["max_age_seconds"]
    require(COMMIT_RE.fullmatch(commit) and type(limit) is int and limit > 0, "需完整提交及有效時限")
    require(isinstance(index, list) and len(index) == len(KINDS)
            and {r["kind"] for r in index} == set(KINDS), "產物缺件、重複或類型不符")
    require(directory.is_dir() and not directory.is_symlink(), "證據目錄無效")
    schema = Path(__file__).resolve().parents[1] / "schemas/gate-result.schema.json"
    validator = Draft202012Validator(read(schema.read_bytes()), format_checker=Draft202012Validator.FORMAT_CHECKER)
    now = timestamp(at)
    ids = set()
    states = {}
    for row in index:
        kind = row["kind"]
        workflow = expected["workflows"][kind]
        require(isinstance(workflow, str) and workflow.strip() and row["workflow"] == workflow, "工作流程不符")
        require(row["commit"] == commit, "產物提交不符")
        aid = row["artifact_id"]
        require(type(aid) is int and aid > 0 and aid not in ids, "產物識別碼重複或無效")
        ids.add(aid)
        created = timestamp(row["created"])
        require(0 <= (now - created).total_seconds() <= limit, "產物超出時間範圍")
        path = directory / (kind + ".json")
        require(path.is_file() and not path.is_symlink(), "檔案缺席或為連結")
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == row["sha256"], "檔案摘要不符")
        data = read(raw)
        if kind in REQUIRED_GATES:
            require(validator.is_valid(data), "閘門結構不符")
            require(data["gate"] == kind and data.get("commit") == commit, "閘門或提交不符")
            start, finish = timestamp(data["started_at"]), timestamp(data["finished_at"])
            require(start <= finish <= created and (now - finish).total_seconds() <= limit, "閘門時間不符")
            state = data["status"]
            require(finalize(data)["status"] == state, "閘門與最終判定不符")
            require(state in {"pass", "fail"} or (kind == "G5" and state == "not_applicable"), "閘門未完成")
            if state in {"pass", "fail"}:
                require(data["tools"], "缺少工具紀錄")
            if state == "fail":
                # 最終判定保留 fail 的優先序。另以只含控制與工具的副本核對完整性，原判定照實保留。
                coverage = dict(gate=kind, status="pass", coverage=data["coverage"], tools=data["tools"])
                require(finalize(coverage)["status"] == "pass", "失敗閘門缺少完整控制或工具紀錄")
            states[kind] = state
        elif kind == "sbom":
            require(component_keys(data), "缺少可核對的 SBOM 元件")
        else:
            require(data["commit"] == commit, "發現清單提交不符")
            require(isinstance(data["findings"], list) and all(isinstance(f, dict) for f in data["findings"]),
                    "缺少發現清單")
    return dict(checked=len(ids), gate_states=states, status="consistent")


def selftest():
    try:
        read(b'{"commit":1,"commit":2}')
    except EvidenceError:
        return timestamp("2027-01-01T00:00:00Z") == timestamp("2027-01-01T08:00:00+08:00")
    return False


def main():
    if sys.argv[1:] == ["selftest"]:
        ok = selftest()
        print(json.dumps({"selftest": "ok" if ok else "FAIL"}))
        return 0 if ok else 1
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("expected", "index", "directory"):
        p.add_argument(field, type=Path)
    p.add_argument("--at", default=datetime.now(timezone.utc).isoformat())
    args = p.parse_args()
    try:
        result = check(read(args.expected.read_bytes()), read(args.index.read_bytes()), args.directory, args.at)
    except EvidenceError as e:
        result = dict(status="incomplete", status_reason=str(e))
    except (SbomError, OSError, ValueError, KeyError, AttributeError, TypeError, OverflowError, RecursionError):
        result = dict(status="incomplete", status_reason="輸入缺件或格式不符")
    print(json.dumps(result, ensure_ascii=False))
    if result["status"] == "incomplete":
        return 2
    return int("fail" in result["gate_states"].values())


if __name__ == "__main__":
    sys.exit(main())
