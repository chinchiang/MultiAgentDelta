"""唯讀報告共用輸入與輸出。缺件時只輸出固定原因，不回顯原始資料或憑證。"""
import json
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise InvalidReport(reason)


class InvalidReport(ValueError):
    """可安全顯示的診斷。"""


def records(path, fields, *, allow_empty=False):
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    require(isinstance(rows, list) and (rows or allow_empty), "需要 JSON 陣列及可核對的資料列")
    for row in rows:
        require(isinstance(row, dict) and all(isinstance(row.get(k), str) and row[k].strip() for k in fields),
                "資料列缺少必要字串欄位")
    return rows


def emit(make):
    try:
        result = make()
    except InvalidReport as exc:
        result = {"status": "incomplete", "status_reason": str(exc)}
    except (ValueError, KeyError, TypeError, OSError, OverflowError, AttributeError, RecursionError, RuntimeError) as exc:
        result = {"status": "incomplete", "status_reason": f"資料缺失或格式不符（{type(exc).__name__}）"}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    if result.get("status") == "incomplete":
        return 2
    return 1 if result.get("different") else 0


def run_selftest(check):
    def result():
        ok = check()
        return {"selftest": "ok"} if ok else {"selftest": "FAIL", "different": True}

    return emit(result)
