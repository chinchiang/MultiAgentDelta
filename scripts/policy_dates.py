#!/usr/bin/env python3
"""政策例外與 G1 allowlist 的 expires 解析（#497）：只接受純日期，不依賴 PyYAML（g1_screen 不在匯入時要求 PyYAML）。

expires 必須是 YYYY-MM-DD：YAML 不加引號的日期解析成 date，字串照 YYYY-MM-DD 解析。下列一律視為格式無效（呼叫端把該筆
例外列入 ignored、不套用），不靜默截成日期，避免期限語意被猜測：
- 不加引號的 `2027-01-10 00:00:00`、`2027-01-10T00:00:00`：YAML 解析成 datetime。datetime 是 date 的子類別，以前通過
  isinstance(exp, date)，接著 exp < today 拋 TypeError，G0–G3 與 build_reports 全部 traceback（#497）。
- 含時間的字串、Python 3.11 起 date.fromisoformat 也接受的 20270110、2027-W02 這類寫法。

用法：
  parse_expires(value) -> date | None     # None ＝ 格式無效
  python3 scripts/policy_dates.py selftest
"""
from __future__ import annotations
import re, sys
from datetime import date, datetime

EXPIRES_FORMAT = "YYYY-MM-DD"
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def parse_expires(value) -> date | None:
    """expires → date；不是純日期（datetime、含時間、其他寫法、非字串）→ None。"""
    if isinstance(value, datetime):          # 必須先判斷：datetime 是 date 的子類別
        return None
    if isinstance(value, date):
        return value
    if isinstance(value, str) and _ISO_DATE.fullmatch(value):
        try:
            return date.fromisoformat(value)
        except ValueError:                   # 2027-02-30 這類不存在的日期
            return None
    return None


def selftest() -> list[str]:
    fails = []
    cases = [
        ("2027-01-10", date(2027, 1, 10)), (date(2027, 1, 10), date(2027, 1, 10)),
        (datetime(2027, 1, 10, 0, 0), None), ("2027-01-10 00:00:00", None), ("2027-01-10T00:00:00", None),
        ("20270110", None), ("2027-W02", None), ("2027-02-30", None), ("明年", None), ("", None), (None, None),
        (20270110, None), (" 2027-01-10", None),
    ]
    for value, want in cases:
        got = parse_expires(value)
        if got != want or type(got) is not type(want):
            fails.append(f"parse_expires({value!r}) 應為 {want!r}（得到 {got!r}）")
    # 不加引號的 datetime 寫法經 YAML 解析成 datetime（有 PyYAML 時核對；本模組本身不依賴 PyYAML）
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        for text in ("expires: 2027-01-10 00:00:00", "expires: 2027-01-10T00:00:00"):
            v = yaml.safe_load(text)["expires"]
            if not isinstance(v, datetime) or parse_expires(v) is not None:
                fails.append(f"{text!r} 經 YAML 解析成 {type(v).__name__}，應視為格式無效")
        if parse_expires(yaml.safe_load("expires: 2027-01-10")["expires"]) != date(2027, 1, 10):
            fails.append("不加引號的 YYYY-MM-DD 經 YAML 解析成 date，應照常採用")
    return fails


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        f = selftest()
        print("\n".join(f) or "selftest 通過")
        sys.exit(1 if f else 0)
    print(__doc__)
    sys.exit(2)
