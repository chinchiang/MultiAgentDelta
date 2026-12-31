#!/usr/bin/env python3
"""VibeSec 外部專案導入自舉腳本（#559）。

將本框架必需的工作流、腳本、schema、設定與範本複製到目標專案，並自動產出「去專案化」的初始設定
（vibesec.yaml 預設 mode: shadow、blocking-policy.yaml 清空本 repo 專屬例外、target-profiles.yaml 空白範本）。

用法：
  python3 scripts/bootstrap_project.py --dest /path/to/target-repo --project-name my-app --owner appsec-team \
      [--risk-tier L2] [--contains-llm] [--no-vulnapp] [--overwrite]
  python3 scripts/bootstrap_project.py selftest
"""
from __future__ import annotations
import argparse, pathlib, shutil, sys
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent

COPY_DIRS = (
    ".github/workflows",
    ".github/actions",
    ".github/scripts",
    "scripts",
    "schemas",
    "config",
    "docs/templates",
    "tests",
)
COPY_FILES = (
    ".github/CODEOWNERS",
    ".semgrepignore",
    ".pre-commit-config.yaml",
    "requirements-ci.txt",
    "requirements-evals.txt",
    "requirements-garak.txt",
)


def _copy_tree(src: pathlib.Path, dst: pathlib.Path, *, overwrite: bool) -> int:
    count = 0
    for p in sorted(src.rglob("*")):
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        rel = p.relative_to(src)
        out = dst / rel
        if p.is_dir():
            out.mkdir(parents=True, exist_ok=True)
        elif p.is_file():
            out.parent.mkdir(parents=True, exist_ok=True)
            if out.exists() and not overwrite:
                continue
            shutil.copy2(p, out)
            count += 1
    return count


def bootstrap(
    source_root: pathlib.Path,
    dest_root: pathlib.Path,
    *,
    project_name: str,
    owner: str,
    risk_tier: str = "L2",
    contains_llm: bool = False,
    include_vulnapp: bool = True,
    overwrite: bool = False,
) -> dict:
    if risk_tier not in ("L1", "L2", "L3"):
        raise ValueError(f"risk_tier 必須是 L1／L2／L3（得到 {risk_tier!r}）")
    dest_root.mkdir(parents=True, exist_ok=True)
    copied = 0
    dirs = list(COPY_DIRS) + (["examples/vulnapp"] if include_vulnapp else [])
    for rel_dir in dirs:
        src = source_root / rel_dir
        if src.is_dir():
            copied += _copy_tree(src, dest_root / rel_dir, overwrite=overwrite)
    for rel_file in COPY_FILES:
        src = source_root / rel_file
        if src.is_file():
            out = dest_root / rel_file
            out.parent.mkdir(parents=True, exist_ok=True)
            if not out.exists() or overwrite:
                shutil.copy2(src, out)
                copied += 1

    # 1. 去專案化 vibesec.yaml：預設 mode: shadow、目標專案名稱與 owner
    vs_cfg = yaml.safe_load((source_root / "vibesec.yaml").read_text(encoding="utf-8"))
    vs_cfg["mode"] = "shadow"
    vs_cfg["risk_tier"] = risk_tier
    vs_cfg["project"] = {
        "name": project_name,
        "owner": owner,
        "threat_model": "docs/threat-model.yaml",
        "contains_llm": bool(contains_llm),
    }
    (dest_root / "vibesec.yaml").write_text(
        "# VibeSec 主設定檔（由 scripts/bootstrap_project.py 產生，試點期預設 mode: shadow）\n"
        + yaml.safe_dump(vs_cfg, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )

    # 2. 清空本 repo 專屬的 blocking-policy exceptions
    bp_path = dest_root / "config/policy/blocking-policy.yaml"
    bp_cfg = yaml.safe_load((source_root / "config/policy/blocking-policy.yaml").read_text(encoding="utf-8"))
    bp_cfg["exceptions"] = []
    bp_path.write_text(
        "# VibeSec 阻擋政策（已清空 MultiAgentDelta 專屬 exceptions，#559）\n"
        + yaml.safe_dump(bp_cfg, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )

    # 3. target-profiles.yaml：若不含靶場則清空為空白範本
    tp_path = dest_root / "config/target-profiles.yaml"
    if not include_vulnapp:
        tp_path.write_text(
            "# VibeSec 受測服務宣告（請依 schemas/target-profile.schema.json 新增貴專案的 staging origin）\n"
            "targets: {}\n",
            encoding="utf-8",
        )

    # 4. 若目標沒有 docs/threat-model.yaml，複製範本供 G0 填寫
    tm_dst = dest_root / "docs/threat-model.yaml"
    tm_src = source_root / "docs/templates/threat-model.yaml"
    if tm_src.is_file() and (not tm_dst.exists() or overwrite):
        tm_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(tm_src, tm_dst)

    return {"dest": str(dest_root), "files_copied": copied, "project_name": project_name, "risk_tier": risk_tier}


def selftest() -> list[str]:
    import tempfile
    fails: list[str] = []
    with tempfile.TemporaryDirectory() as d:
        dest = pathlib.Path(d) / "demo"
        bootstrap(ROOT, dest, project_name="demo-app", owner="sec-team", risk_tier="L2", include_vulnapp=False)
        vs = yaml.safe_load((dest / "vibesec.yaml").read_text(encoding="utf-8"))
        bp = yaml.safe_load((dest / "config/policy/blocking-policy.yaml").read_text(encoding="utf-8"))
        tp = yaml.safe_load((dest / "config/target-profiles.yaml").read_text(encoding="utf-8"))
        if vs["mode"] != "shadow" or vs["risk_tier"] != "L2" or vs["project"]["name"] != "demo-app":
            fails.append(f"vibesec.yaml 未正確去專案化：{vs}")
        if bp.get("exceptions") != []:
            fails.append(f"blocking-policy.yaml exceptions 應為空：{bp.get('exceptions')}")
        if tp.get("targets") != {}:
            fails.append(f"不含靶場時 target-profiles.yaml 應為空：{tp}")
        for req in (".github/CODEOWNERS", ".semgrepignore", "docs/threat-model.yaml"):
            if not (dest / req).is_file():
                fails.append(f"缺少必要檔案：{req}")
    return fails


def main(argv=None) -> int:
    if argv is None and sys.argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="VibeSec 外部專案導入自舉腳本（#559）")
    ap.add_argument("--dest", required=True, type=pathlib.Path, help="目標專案根目錄")
    ap.add_argument("--project-name", required=True, help="目標專案名稱（寫入 vibesec.yaml）")
    ap.add_argument("--owner", required=True, help="負責團隊名稱（寫入 vibesec.yaml）")
    ap.add_argument("--risk-tier", choices=("L1", "L2", "L3"), default="L2")
    ap.add_argument("--contains-llm", action="store_true", help="目標專案含 LLM／Agent 元件")
    ap.add_argument("--no-vulnapp", action="store_true", help="不複製 examples/vulnapp 靶場")
    ap.add_argument("--overwrite", action="store_true", help="覆蓋目標既有檔案")
    a = ap.parse_args(argv)
    info = bootstrap(
        ROOT, a.dest,
        project_name=a.project_name, owner=a.owner, risk_tier=a.risk_tier,
        contains_llm=a.contains_llm, include_vulnapp=not a.no_vulnapp, overwrite=a.overwrite,
    )
    print(f"bootstrap 完成：{info['dest']}（複製 {info['files_copied']} 檔；mode=shadow；risk_tier={info['risk_tier']}）")
    print("下一步：請先將此導入 commit 合併或推送至目標專案的 default branch（main）建立 _trusted/ 基準，之後 PR 的 pr-gates.yml 才會正常運作。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
