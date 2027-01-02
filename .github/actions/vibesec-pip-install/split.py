"""依 uv 的 via 註記取出每個工具的遞移閉包，原封不動保留版本與雜湊。"""
import argparse
from pathlib import Path
import re


def split(source, target):
    blocks = {}
    children = {}
    text = source.read_text(encoding="utf-8")
    for block in re.split(r"(?=^[\w.-]+==)", text, flags=re.M)[1:]:
        name = block.partition("==")[0]
        if name in blocks or "--hash=sha256:" not in block:
            raise ValueError("鎖檔套件重複或缺少雜湊")
        blocks[name] = block
        for parent in re.findall(r"^    # (?:via |  )([\w.-]+)$", block, re.M):
            children.setdefault(parent, set()).add(name)
    for tool in ("semgrep", "checkov"):
        seen = set()
        pending = [tool]
        while pending:
            package = pending.pop()
            if package not in seen:
                seen.add(package)
                pending.extend(children.get(package, ()))
        if seen & {"semgrep", "checkov"} != {tool} or len(seen) < 2:
            raise ValueError("工具相依關係缺失或交叉")
        (target / f"{tool}.txt").write_text("".join(blocks[p] for p in sorted(seen)), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    split(args.source, args.target)
