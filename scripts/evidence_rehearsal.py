"""離線核對分級差異、解析警告與發布檔案。只讀已取得的證據，不執行發布。"""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import lzma
import math
from pathlib import Path
import sys
import tempfile
import zipfile
import zlib

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_guard
import g1_sbom
import release_inputs as release
import review_boundaries as boundaries
from release_inputs import read, require, timestamp


def classes(trusted, target):
    try:
        reference = boundaries.declared_class(trusted)
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, yaml.YAMLError):
        return dict(status="incomplete", status_reason="受信任樹缺少可核對的分級，未推定允許傳送")
    data = boundaries.inspect(trusted, target, reference)
    if data["project_class"] is not None:
        data["class_changed"] = data["project_class"] != reference
        data["review_needed"] |= data["class_changed"]
    return dict(data, reference_class=reference)


def timings(run, paths):
    rules = run["time"]["rules"]
    require(isinstance(rules, list) and rules and all(isinstance(r, str) and r for r in rules)
            and len(set(rules)) == len(rules), "計時規則缺漏或重複")
    seen = set()
    count = 0
    for row in run["time"]["targets"]:
        name = row["path"]
        if name not in paths:
            continue
        scores = row["match_times"]
        require(isinstance(scores, list) and len(scores) == len(rules)
                and all(type(v) in (int, float) and math.isfinite(v) for v in scores), "計時欄位不符")
        seen.add(name)
        count += sum(v > 0 for v in scores)
    require(seen == paths, "缺少原始警告路徑的計時資料")
    return count


def parser_pair(before, after):
    # 診斷副本不能替原檔取得覆蓋率。計時僅描述工具輸出，包含同一路徑的多次記錄。
    errors = before["errors"]
    require(isinstance(errors, list) and errors and all(e["type"] == "Other syntax error"
            and isinstance(e["path"], str) and e["path"] for e in errors), "需要原檔語法錯誤紀錄")
    paths = {e["path"] for e in errors}
    require(isinstance(before["version"], str) and before["version"] and before["version"] == after["version"],
            "版本缺漏或不符")
    original = sorted(t["path"] for t in before["time"]["targets"])
    require(all(isinstance(path, str) and path for path in original)
            and original == sorted(t["path"] for t in after["time"]["targets"]), "計時路徑不符")
    require(after["errors"] == [] and before["time"]["rules"] == after["time"]["rules"], "診斷仍有錯誤或規則不一致")
    require(isinstance(before["results"], list) and isinstance(after["results"], list), "缺少掃描結果")
    return dict(status="incomplete", status_reason="原檔仍有剖析錯誤", affected=len(paths),
                original_nonzero=timings(before, paths), diagnostic_nonzero=timings(after, paths),
                original_hits=len(before["results"]), diagnostic_hits=len(after["results"]))


def archive(expected, row, directory, now):
    source, run = row["source"], row["run"]
    link = source["workflow_run"]
    require(run["repository"]["full_name"] == expected["repository"] and
            artifact_guard.REPO_RE.fullmatch(expected["repository"]), "來源專案不符")
    require(type(row["run_id"]) is int and row["run_id"] > 0 and
            all(type(v) is int and v == row["run_id"] for v in (run["id"], link["id"]))
            and type(source["id"]) is int and source["id"] == row["artifact_id"], "執行或產物識別碼不符")
    require(run["path"] == row["workflow"] and run["head_sha"] == link["head_sha"] == expected["commit"]
            and run["status"] == "completed" and run["conclusion"] == "success", "工作流程或提交不符")
    require(source["expired"] is False and timestamp(source["created_at"]) == timestamp(row["created"])
            and timestamp(source["expires_at"]) > now, "產物已過期或時間不符")
    path = directory / (row["kind"] + ".zip")
    require(path.is_file() and not path.is_symlink(), "缺少一般 ZIP 檔")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == artifact_guard.norm_digest(source["digest"]), "ZIP 摘要不符")
    # 只從已核對摘要的位元組讀取指定成員，不將壓縮檔展開到工作樹。
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        name = row["kind"] + ".json"
        require(z.namelist() == [name], "ZIP 成員不唯一或名稱不符")
        digest = hashlib.sha256()
        with z.open(name) as member:
            for chunk in iter(lambda: member.read(65536), b""):
                digest.update(chunk)
        require(digest.hexdigest() == row["sha256"], "ZIP 成員與獨立索引不符")


def rehearse(expected, index, directory, repository, at):
    summary = release.check(expected, index, directory, at)
    runs = {}
    for row in index:
        archive(expected, row, directory, timestamp(at))
        require(runs.setdefault(row["run_id"], row["workflow"]) == row["workflow"], "同一執行的工作流程不一致")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        require(g1_sbom.export_tree(repository, expected["commit"], root) == expected["commit"], "匯出提交不符")
        sbom = (directory / "sbom.json").read_bytes()
        require(hashlib.sha256(sbom).hexdigest() == next(r["sha256"] for r in index if r["kind"] == "sbom"),
                "SBOM 內容改變")
        result = g1_sbom.check(read(sbom), root)
        require(result["status"] == "pass" and result["lockfiles"]
                and all(v["pinned"] for v in result["lockfiles"].values()), "鎖定版本缺漏或無法核對")
    return dict(summary, locks=len(result["lockfiles"]))


def main():
    if sys.argv[1:] == ["selftest"]:
        try:
            timings({"time": {"rules": [], "targets": []}}, {"a"})
        except release.EvidenceError:
            print('{"selftest":"ok"}')
            return 0
        return 1
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    for mode, names in (("classes", "trusted target"), ("parser", "original diagnostic"),
                        ("release", "expected index directory repository")):
        cmd = sub.add_parser(mode)
        for name in names.split():
            cmd.add_argument(name, type=Path)
        if mode == "release":
            cmd.add_argument("--at", default=datetime.now(timezone.utc).isoformat())
    args = p.parse_args()
    try:
        if args.mode == "classes":
            data = classes(args.trusted, args.target)
        elif args.mode == "parser":
            data = parser_pair(read(args.original.read_bytes()), read(args.diagnostic.read_bytes()))
        else:
            data = rehearse(read(args.expected.read_bytes()), read(args.index.read_bytes()),
                            args.directory, args.repository, args.at)
    except release.EvidenceError as exc:
        data = dict(status="incomplete", status_reason=str(exc))
    except (ValueError, KeyError, OSError, RuntimeError, TypeError, AttributeError, OverflowError, EOFError,
            zipfile.BadZipFile, lzma.LZMAError, zlib.error, yaml.YAMLError, g1_sbom.SbomError):
        data = dict(status="incomplete", status_reason="證據缺件、格式錯誤或無法核對")
    print(json.dumps(data, ensure_ascii=False))
    if data.get("status") == "incomplete":
        return 2
    return int(data.get("review_needed", False) or "fail" in data.get("gate_states", {}).values())


if __name__ == "__main__":
    sys.exit(main())
