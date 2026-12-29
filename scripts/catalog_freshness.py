#!/usr/bin/env python3
"""config/catalogs/ 的上游資訊與核對日期（#391）：每份目錄都要有 upstream 區塊，太久沒對照上游就警告。

由 scripts/validate.py 呼叫 check(catalog_dir, today) -> (errors, warnings)：
  錯誤  缺 upstream／name／reviewed、reviewed 不是 YYYY-MM-DD 或比今天晚、目錄檔沒有登記門檻、讀不到
  警告  距 reviewed 超過門檻天數
門檻寫在本檔，不放在目錄裡，改目錄內容的變更不能順手放寬。日期以 UTC 的今天比較。

  python3 scripts/catalog_freshness.py selftest
"""
from __future__ import annotations
import datetime, pathlib, sys, tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from policy_dates import parse_expires as parse_date  # noqa: E402  只接受 YYYY-MM-DD

MAX_AGE_DAYS = {
    "asvs-5.0-controls.yaml": 365,
    "cve-references.yaml": 90,
    "cwe-map.yaml": 180,
    "llm-top10-2025.yaml": 365,
    "maestro-layers.yaml": 365,
    "review-domains.yaml": 365,
}


def check(catalog_dir: pathlib.Path, today: datetime.date) -> tuple[list[str], list[str]]:
    import yaml
    errors: list[str] = []
    warnings: list[str] = []
    for path in sorted([*catalog_dir.glob("*.yaml"), *catalog_dir.glob("*.yml")]):
        name = path.name
        limit = MAX_AGE_DAYS.get(name)
        if limit is None:
            errors.append(f"{name}：沒有登記核對期限（scripts/catalog_freshness.py 的 MAX_AGE_DAYS）")
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, yaml.YAMLError) as e:
            errors.append(f"{name}：讀不到上游資訊（{type(e).__name__}）")
            continue
        upstream = data.get("upstream") if isinstance(data, dict) else None
        if not isinstance(upstream, dict):
            errors.append(f"{name}：缺 upstream 區塊")
            continue
        if not str(upstream.get("name") or "").strip():
            errors.append(f"{name}：upstream 缺 name")
        reviewed = parse_date(upstream.get("reviewed"))
        if reviewed is None:
            errors.append(f"{name}：upstream.reviewed 缺少或不是 YYYY-MM-DD（{upstream.get('reviewed')!r}）")
            continue
        age = (today - reviewed).days
        if age < 0:
            errors.append(f"{name}：upstream.reviewed {reviewed} 比今天（UTC {today}）晚")
        elif limit is not None and age > limit:
            warnings.append(f"{name}：上次對照上游是 {reviewed}，已 {age} 天（期限 {limit} 天）；重新核對後才能更新 reviewed")
    return errors, warnings


def selftest() -> list[str]:
    fails: list[str] = []
    today = datetime.date(2030, 6, 1)
    name = "cve-references.yaml"
    limit = MAX_AGE_DAYS[name]
    ok_day = today - datetime.timedelta(days=limit)
    old_day = ok_day - datetime.timedelta(days=1)
    cases = [  # (說明, 檔名, 內容, 錯誤數, 警告數)
        ("剛好在期限上", name, f'upstream: {{name: x, reviewed: "{ok_day}"}}', 0, 0),
        ("超過一天只警告", name, f'upstream: {{name: x, reviewed: "{old_day}"}}', 0, 1),
        ("今天", name, f'upstream: {{name: x, reviewed: "{today}"}}', 0, 0),
        ("未來", name, f'upstream: {{name: x, reviewed: "{today + datetime.timedelta(days=1)}"}}', 1, 0),
        ("不存在的日期", name, 'upstream: {name: x, reviewed: "2026-13-01"}', 1, 0),
        ("不加引號的不存在日期", name, "upstream: {name: x, reviewed: 2026-13-01}", 1, 0),
        ("缺 upstream", name, "version: 1", 1, 0),
        ("缺 name", name, f'upstream: {{reviewed: "{today}"}}', 1, 0),
        ("缺 reviewed", name, "upstream: {name: x}", 1, 0),
        ("空檔", name, "", 1, 0),
        ("YAML 壞掉", name, "upstream: [", 1, 0),
        ("沒登記期限的新目錄", "new.yaml", f'upstream: {{name: x, reviewed: "{today}"}}', 1, 0),
    ]
    for label, fname, text, want_e, want_w in cases:
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, fname).write_text(text + "\n", encoding="utf-8")
            try:
                errors, warnings = check(pathlib.Path(d), today)
            except Exception as e:  # noqa: BLE001  任何輸入都要回報，不可崩潰
                fails.append(f"{label}：崩潰 {type(e).__name__}")
                continue
        if (len(errors), len(warnings)) != (want_e, want_w):
            fails.append(f"{label}：應為 {want_e} 錯誤 {want_w} 警告（得到 {errors} {warnings}）")
    return fails


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        _fails = selftest()
        for f in _fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        sys.exit(1 if _fails else 0)
    print(__doc__.strip())
    sys.exit(2)
