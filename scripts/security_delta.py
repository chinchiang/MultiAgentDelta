"""比對兩個完整警報快照。消失只代表後一份快照未列，不等於已修補。"""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_io import emit, records, require, run_selftest


def snapshot(path):
    keys = ("manifest", "name", "advisory")
    index = {}
    for row in records(path, keys + ("severity",), allow_empty=True):
        key = tuple(row[k] for k in keys)
        require(key not in index, "同一檔案、套件及公告重複，無法唯一比對")
        require(row["severity"] in {"critical", "high", "medium", "low"}, "未知的嚴重度")
        require(row.get("fixed") is None or isinstance(row["fixed"], str), "修補版本格式錯誤")
        index[key] = {k: row.get(k) for k in (*keys, "severity", "fixed")}
    return index


def compare(before, after):
    old, new = snapshot(before), snapshot(after)
    return dict(different=old != new,
                added=[new[k] for k in sorted(new.keys() - old.keys())],
                removed=[old[k] for k in sorted(old.keys() - new.keys())],
                changed=[dict(before=old[k], after=new[k]) for k in sorted(old.keys() & new.keys())
                         if old[k] != new[k]])


def selftest():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "snapshot.json"
        path.write_text("[]", encoding="utf-8")
        return not compare(path, path)["different"]


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(run_selftest(selftest))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()
    sys.exit(emit(lambda: compare(args.before, args.after)))
