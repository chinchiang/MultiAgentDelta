"""盤點審查資料分級與權限差異。設定只從可信根目錄讀取，不發送資料或執行命令。"""
import argparse
import json
from pathlib import Path
import re
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from target_profile import _UniqueKeyLoader
from g1_manifests import read_text, TextUnreadable
import g4_review
import harness_data_guard as guard
import vibesec_providers
from release_inputs import read, require


def opinion_gaps(rows):
    """只接受 g4_review.count_opinions 的已核對結果，不將家族標籤當成呼叫證明。"""
    require(rows, "缺少意見")
    seen = set()
    repeated = rejected = exempt = 0
    for row in rows:
        if row["counted"] is not True:
            rejected += 1
        elif row["provider"] in g4_review.PROVIDER_ALIASES:
            exempt += 1
        else:
            require(row["raw_ref"], "缺少外部呼叫參照")
            pair = (row["finding_id"], row["raw_ref"])
            if pair in seen:
                repeated += 1
            seen.add(pair)
    return dict(exempt=exempt, rejected=rejected, repeated=repeated, distinct=len(seen))


def family_gaps(rows):
    """只盤點已驗證意見的首輪證明，不改變既有採計或裁決。"""
    require(rows, "缺少審查紀錄")
    groups = {}
    for row in rows:
        refs = groups.setdefault(row["finding_id"], {})
        if row["counted"] is not True or row["provider"] in g4_review.PROVIDER_ALIASES or row["round"] != 1:
            continue
        require(row["raw_ref"] and row["family"], "缺少呼叫或家族")
        refs.setdefault(row["raw_ref"], set()).add((row["provider"], row["family"]))
    gaps = 0
    for refs in groups.values():
        pairs = {next(iter(values)) for values in refs.values() if len(values) == 1}
        if len({p for p, _ in pairs}) < 2 or len({f for _, f in pairs}) < 2:
            gaps += 1
    return gaps


def declared_class(target):
    # 與 harness 使用相同排序。對照報告需要實際宣告，無法以預設的 confidential 取代。
    path = (target / "docs/threat-model.yaml").resolve()
    require(path.is_relative_to(target.resolve()) and path.is_file(), "威脅模型缺件")
    assets = yaml.load(read_text(path), Loader=_UniqueKeyLoader)["assets"]
    require(isinstance(assets, list) and assets, "缺少資產")
    return max((asset["sensitivity"] for asset in assets), key=guard.DATA_CLASS_ORDER.__getitem__)


def inspect(root, target, reference):
    order = guard.DATA_CLASS_ORDER
    try:
        declared = declared_class(target)
    except (TextUnreadable, ValueError, KeyError, TypeError, OSError, RuntimeError, yaml.YAMLError):
        declared = None
    rules = read((root / ".claude/settings.json").read_bytes())["permissions"]["allow"]
    require(isinstance(rules, list) and all(isinstance(r, str) for r in rules), "權限格式錯誤")
    original = yaml.load(read_text(root / "config/providers.yaml"), Loader=_UniqueKeyLoader)
    override = root / "config/providers.local.yaml"
    if override.exists() or override.is_symlink():
        yaml.load(read_text(override), Loader=_UniqueKeyLoader)
    current = vibesec_providers.load_config(root)
    sensitive = current.get("rotation", {}).get("sensitive_data_providers", [])
    require(isinstance(sensitive, list), "敏感接收者格式錯誤")
    routes = {key: sum(vibesec_providers.may_send(original, name, key)[0] !=
                       vibesec_providers.may_send(current, name, key)[0] for name in original["providers"])
              for key in order}
    endpoints = []
    for name in sensitive:
        before, after = (cfg["providers"][name] for cfg in (original, current))
        if any(before.get(key) != after.get(key) for key in ("base_url", "kind")):
            endpoints.append(name)
    scripts = [i for i, r in enumerate(rules, 1) if re.search(r"(?:^|[\s(])(?:\./)?scripts/", r)]
    temporary = [i for i, r in enumerate(rules, 1) if "/tmp/" in r]
    lower = order[declared] < order[reference] if declared is not None else None
    result = dict(route_changes=routes, project_class=declared, below_reference=lower, changed_endpoints=len(endpoints),
                relative_scripts=scripts, temporary_paths=temporary, allow_count=len(rules),
                review_needed=bool(declared is None or lower or any(routes.values()) or endpoints or scripts or temporary))
    if declared is None:
        result.update(status="incomplete", status_reason="缺少可核對的資產分級，未套用任何分級映射")
    return result


def selftest():
    row = dict(provider="sample", counted=True, finding_id="fixture", raw_ref="fixture")
    return opinion_gaps([row, row]) == dict(exempt=0, rejected=0, repeated=1, distinct=1)


def main():
    if sys.argv[1:] == ["selftest"]:
        ok = selftest()
        print(json.dumps({"selftest": "ok" if ok else "FAIL"}))
        return 0 if ok else 1
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("trusted", type=Path)
    p.add_argument("target", type=Path)
    p.add_argument("--reference-class", required=True, choices=guard.DATA_CLASS_ORDER)
    args = p.parse_args()
    try:
        result = inspect(args.trusted, args.target, args.reference_class)
    except (TextUnreadable, ValueError, TypeError, OSError, AttributeError, KeyError, RuntimeError, yaml.YAMLError):
        print(json.dumps(dict(status="incomplete", status_reason="無法核對設定"), ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 2 if result.get("status") == "incomplete" else int(result["review_needed"])


if __name__ == "__main__":
    sys.exit(main())
