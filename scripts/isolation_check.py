"""檢查無憑證的 c-claude 測試容器快照。只報告一致性，不作為 G0 核准。"""
import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_io import emit, require, run_selftest
from release_inputs import read

DESTINATIONS = {"/work": "work", "/work/scratch": "scratch", "/home/agent/.claude": "claude-home"}


def inspect(row, image, project):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) and row["image"] == image, "映像識別碼不符")
    require(re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project), "專案名稱不符")
    require(type(row["uid"]) is int and row["uid"] == 1000 and row["privileged"] is False, "使用者或權限不符")
    require(row["cap_add"] in (None, []) and row["cap_drop"] == ["ALL"]
            and re.fullmatch(r"0{16}", row["cap_eff"]), "容器能力不符")
    require(type(row["no_new_privs"]) is int and row["no_new_privs"] == 1
            and row["docker_socket"] is False, "權限限制或 socket 不符")
    mounts = row["mounts"]
    require(isinstance(mounts, list) and len(mounts) == len(DESTINATIONS)
            and {m["Destination"] for m in mounts} == set(DESTINATIONS), "掛載點不完整或重複")
    for item in mounts:
        expected = project + "_" + DESTINATIONS[item["Destination"]]
        require(item["Type"] == "volume" and item["Name"] == expected, "掛載類型或專案卷不符")
    return {"volumes": len(mounts), "status": "consistent"}


def selftest():
    try:
        inspect({}, "invalid", "fixture")
    except ValueError:
        return True
    return False


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(run_selftest(selftest))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("image")
    parser.add_argument("project")
    args = parser.parse_args()
    sys.exit(emit(lambda: inspect(read(args.snapshot.read_bytes()), args.image, args.project)))
