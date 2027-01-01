"""從專案鎖檔及其直接宣告產生版本清單，不安裝套件。"""
import argparse
from pathlib import Path
import re
import tomllib
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g1_manifests as manifests
from report_io import emit, require

LOCKS = ("requirements-ci.txt", "requirements-evals.txt", "requirements-garak.txt",
         "examples/vulnapp/uv.lock", "config/promptfoo/package-lock.json")


def normalize(name):
    return re.sub(r"[-_.]+", "-", name.lower())


def inventory(root, locks):
    root = root.resolve()
    items = []

    def check(path):
        require(path.is_file() and path.resolve().is_relative_to(root), "檔案缺席或越界")
        return path

    def parse(path):
        result = manifests.parse_manifest([check(path)], root=root)
        require(result.entries and not result.bad and not result.unparsed, "清單無法完整解析")
        return result.entries

    require(len(set(locks)) == len(locks), "清單重複")
    for lock in locks:
        require(lock in LOCKS, "不支援此鎖檔")
        path = root / lock
        entries = parse(path)
        if lock.endswith(".txt"):
            deps, bad = manifests._requirements(check(path.with_suffix(".in")), root)
            require(deps and not bad and all(v for _, v, _ in deps), "直接相依宣告缺失或未釘選")
            require({(normalize(n), v) for n, v, _ in deps} <= {(normalize(e.name), e.version) for e in entries},
                    "直接宣告與鎖定版本不符")
            direct = {normalize(n) for n, _, _ in deps}
        elif path.name == "uv.lock":
            project = tomllib.loads(check(path.with_name("pyproject.toml")).read_text(encoding="utf-8"))
            direct = {normalize(manifests.pep508(req)[0]) for req in project["project"]["dependencies"]}
            require(direct, "缺少執行期直接宣告")
            require(direct <= {normalize(e.name) for e in entries}, "直接宣告未鎖定")
        else:
            direct = None
        for e in entries:
            flag = e.direct if direct is None else normalize(e.name) in direct
            require(e.version and type(flag) is bool, "缺鎖定版本或相依類別")
            items.append(dict(manifest=lock, name=e.name, version=e.version, ecosystem=e.eco, direct=flag))
    return dict(items=items)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("locks", nargs="*")
    args = parser.parse_args()
    sys.exit(emit(lambda: inventory(args.root, args.locks or LOCKS)))
