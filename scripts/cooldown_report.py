"""依受信任 G1 設定換算候選版本期限，不改變閘門判定。"""
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g1_screen
from report_io import emit, records, require, run_selftest


def utc(value):
    stamp = datetime.fromisoformat(value)
    require(stamp.tzinfo is not None, "時間缺少時區")
    return stamp.astimezone(timezone.utc)


def report(source, at, days):
    require(type(days) is int and days > 0, "無法取得 G1 冷卻天數")
    now = utc(at)
    items = []
    for row in records(source, ("name", "version", "published")):
        start = utc(row["published"])
        require(start <= now, "發布日期晚於查詢時間")
        due = start + timedelta(days=days)
        items.append(dict(name=row["name"], version=row["version"], published=start.isoformat(),
                          eligible_at=due.isoformat(), elapsed=now >= due))
    return dict(at=now.isoformat(), cooldown_days=days, items=items)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--at", default=datetime.now(timezone.utc).isoformat())
    args = parser.parse_args()

    return emit(lambda: report(args.source, args.at, g1_screen.cfg(g1_screen.build_env(None, git=None))["cooldown_days"]))


def selftest():
    return utc("2026-01-01T08:00:00+08:00") == utc("2026-01-01T00:00:00Z")


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(run_selftest(selftest))
    sys.exit(main())
