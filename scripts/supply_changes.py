"""離線列出 npm 鎖定路徑、Python 直接與間接相依、雜湊及 CycloneDX 元件差異。"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g1_manifests as manifests
from release_inputs import read, require
from g1_sbom import norm


def npm(root):
    path = root / "config/promptfoo/package-lock.json"
    packages = read(manifests.read_text(path).encode("utf-8"))["packages"]
    root_pkg = packages[""]
    require(isinstance(root_pkg, dict), "根宣告格式錯誤")
    sections = {}
    for section in manifests.DEP_SECTIONS:
        deps = root_pkg.get(section, {})
        require(isinstance(deps, dict), "根宣告區段格式錯誤")
        for name, version in deps.items():
            key = "node_modules/" + name
            require(packages[key]["version"] == version, "npm 直接版本不符")
            sections.setdefault(key, []).append(section)
    require(sections, "缺少根宣告")
    entries = {}
    for key, pkg in packages.items():
        if not key:
            continue
        require(re.fullmatch(r"(?:node_modules/(?:@[\w.-]+/)?[\w.-]+/?)+", key)
                and manifests.SEMVER.fullmatch(pkg["version"]), "非專案支援的 npm 鎖定格式")
        entries[key] = dict(direct=key in sections, sections=sections.get(key, []),
                            sha256=hashlib.sha256(json.dumps(pkg, sort_keys=True).encode()).hexdigest())
    return entries


def python_locks(root):
    entries = {}
    for group in ("ci", "evals", "garak"):
        source = root / f"requirements-{group}.in"
        lock = source.with_suffix(".txt")
        direct, bad = manifests._requirements(source, root.resolve())
        parsed = manifests.parse_manifest([lock], root=root)
        require(direct and not bad and parsed.entries and not parsed.bad and not parsed.unparsed, "清單無法解析")
        declared = {(norm("pypi", n), v) for n, v, _ in direct}
        require(declared <= {(norm("pypi", e.name), e.version) for e in parsed.entries}, "直接宣告與鎖檔不符")
        for dep in parsed.entries:
            name = norm("pypi", dep.name)
            key = f"{group}/{name}"
            require(dep.version and dep.hashes and key not in entries, "缺少鎖定版本、雜湊或有重複版本")
            entries[key] = dict(version=dep.version, direct=(name, dep.version) in declared,
                                hashes=sorted(dep.hashes))
    return entries


def components(path):
    bom = read(path.read_bytes())
    require(bom["bomFormat"] == "CycloneDX" and isinstance(bom["components"], list) and bom["components"],
            "缺少 CycloneDX 元件")
    def walk(rows):
        require(isinstance(rows, list), "元件格式錯誤")
        for row in rows:
            identity = (row["type"], row.get("group", ""), row["name"], row.get("version", ""), row.get("purl", ""))
            require(all(isinstance(x, str) for x in identity) and row["name"], "缺少元件識別資料")
            yield (*identity[:-1], hashlib.sha256(identity[-1].encode()).hexdigest())
            yield from walk(row.get("components", []))
    return Counter(walk(bom["components"]))


def compare(before, after, sbom, npm_only):
    out = {}
    for label, loader in [("npm", npm), ("python", python_locks)]:
        if label == "python" and npm_only:
            continue
        old, new = loader(before), loader(after)
        out[label + "_removed"] = sorted(old.keys() - new.keys())
        out[label + "_added"] = sorted(new.keys() - old.keys())
        out[label + "_changed"] = sorted(k for k in old.keys() & new.keys() if old[k] != new[k])
        out[label + "_direct_changed"] = sorted(
            k for k in old.keys() & new.keys()
            if old[k]["direct"] != new[k]["direct"])
        if label == "python":
            changes = {}
            for key in out["python_changed"]:
                previous, current = set(old[key]["hashes"]), set(new[key]["hashes"])
                if previous != current:
                    changes[key] = dict(added=sorted(current - previous), removed=sorted(previous - current))
            out["hash_changes"] = changes
    if sbom:
        old, new = map(components, sbom)
        out["sbom_removed"] = sorted((old - new).elements())
        out["sbom_added"] = sorted((new - old).elements())
    return dict(out, different=any(out.values()))


def selftest():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            npm(root)
        except manifests.TextUnreadable:
            return True
    return False


def main():
    if sys.argv[1:] == ["selftest"]:
        ok = selftest()
        print(json.dumps({"selftest": "ok" if ok else "FAIL"}))
        return 0 if ok else 1
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("--sbom", nargs=2, type=Path)
    p.add_argument("--npm-only", action="store_true")
    args = p.parse_args()
    try:
        result = compare(args.before, args.after, args.sbom, args.npm_only)
    except (manifests.TextUnreadable, ValueError, TypeError, KeyError, OSError, AttributeError, RuntimeError, OverflowError):
        print(json.dumps(dict(status="incomplete", status_reason="缺件、格式錯誤或鎖定資料不足"), ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(result["different"])


if __name__ == "__main__":
    sys.exit(main())
