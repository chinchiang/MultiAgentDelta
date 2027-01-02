"""從專案鎖檔及其直接宣告產生版本清單，不安裝套件。"""
import argparse
import json
from pathlib import Path
import re
import tomllib
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g1_manifests as manifests
from report_io import emit, require, run_selftest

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
            project = tomllib.loads(manifests.read_text(check(path.with_name("pyproject.toml"))))
            deps = project["project"]["dependencies"]
            require(isinstance(deps, list) and deps, "缺少執行期直接宣告")
            direct = set()
            for req in deps:
                require(re.fullmatch(r"[a-zA-Z0-9_.-]+(?:\[[a-zA-Z0-9_,.-]+\])?(?:==[0-9][a-zA-Z0-9.+_-]*)?", req),
                        "靶場只支援套件名稱、extras 和精確版本")
                name, version = manifests.pep508(req)
                direct.add(normalize(name))
                require(any(normalize(e.name) == normalize(name) and (version is None or version == e.version)
                            for e in entries), "靶場直接宣告與鎖定版本不符")
        else:
            packages = json.loads(manifests.read_text(path))["packages"]
            root_pkg = packages[""]
            declared = [section for section in manifests.DEP_SECTIONS if section in root_pkg]
            require(declared and any(root_pkg[k] for k in declared), "缺少 npm 根宣告")
            for section in declared:
                for name, version in root_pkg[section].items():
                    package = packages.get("node_modules/" + name)
                    require(package and package.get("version") == version and not package.get("link")
                            and package.get("name", name) == name, "npm 直接宣告缺件或非精確版本")
            direct = None
        for e in entries:
            flag = e.direct if direct is None else normalize(e.name) in direct
            require(e.version and type(flag) is bool, "缺鎖定版本或相依類別")
            items.append(dict(manifest=lock, name=e.name, version=e.version, ecosystem=e.eco, direct=flag))
    return dict(items=items)


def audit(root, locks, alerts, sbom):
    result = inventory(root, locks)
    items = result["items"]
    if alerts:
        from security_delta import snapshot
        rows = []
        for alert in snapshot(alerts).values():
            name = alert["name"]
            manifest = alert["manifest"]
            npm = manifest.endswith("package-lock.json")
            versions = sorted({x["version"] for x in items if x["manifest"] == manifest and
                               (x["name"] == name if npm else normalize(x["name"]) == normalize(name))})
            require(versions, "警報無法對應鎖定套件")
            rows.append(dict(alert, versions=versions))
        result["alerts"] = rows
    if sbom:
        from g1_sbom import component_keys, norm, SbomError
        from release_inputs import read
        try:
            keys = component_keys(read(sbom.read_bytes()))
        except SbomError:
            require(False, "SBOM 無法解析")
        for item in items:
            eco = item["ecosystem"]
            require((eco, norm(eco, item["name"]), item["version"]) in keys, "SBOM 缺少鎖定版本")
        result["sbom_checked"] = len(items)
    return result


def selftest():
    return normalize("One_.Two") == "one-two"


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(run_selftest(selftest))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("locks", nargs="*")
    parser.add_argument("--alerts", type=Path)
    parser.add_argument("--sbom", type=Path)
    args = parser.parse_args()
    sys.exit(emit(lambda: audit(args.root, args.locks or LOCKS, args.alerts, args.sbom)))
