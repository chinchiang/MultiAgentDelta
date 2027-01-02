#!/usr/bin/env python3
"""VibeSec 審查領域目錄讀取與一致性檢查（#351）。

唯一來源：config/catalogs/review-domains.yaml（14 個審查領域）。
供 scripts/prepare_comparison.py（DOMAIN_ROLE）、scripts/build_reports.py（summary.md 第 5 節 14 領域覆蓋率分列）
與 scripts/validate.py（檢查評測案例、docs/09 §8 表格、各控制目錄的 domains 與 domains_exempt_reason 一致）共用。
"""
from __future__ import annotations
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOMAINS_REL = pathlib.Path("config/catalogs/review-domains.yaml")
VALID_ROLES = ("architecture", "appsec", "identity-authz", "supplychain-cicd")
VALID_GATES = ("G0", "G1", "G2", "G3", "G4", "G5", "G6")


def _load_yaml(path: pathlib.Path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def format_roles_doc(roles: list) -> str:
    """把 review-domains.yaml 的 roles 轉成 docs/09 §8 的「主責角色」欄字串。"""
    parts = []
    for r in roles or []:
        if isinstance(r, dict):
            name = str(r.get("role") or "")
            scope = r.get("scope")
            parts.append(f"{name}（{scope}）" if scope else name)
        else:
            parts.append(str(r))
    return "／".join(parts)


def primary_role(roles: list) -> str:
    """兩個主責的領域取第一個（與 prepare_comparison 原先的 DOMAIN_ROLE 一致）。"""
    if not roles:
        return "appsec"
    first = roles[0]
    return str(first["role"] if isinstance(first, dict) else first)


def load_domains(root: pathlib.Path = ROOT) -> list[dict]:
    doc = _load_yaml(root / DOMAINS_REL)
    items = doc.get("domains")
    if not isinstance(items, list):
        raise ValueError(f"{DOMAINS_REL} 缺少 domains 清單")
    return sorted(items, key=lambda d: int(d.get("number") or 0))


def domain_role_map(root: pathlib.Path = ROOT) -> dict[str, str]:
    """{domain_id: primary_role}，供 prepare_comparison.py 取代寫死的 DOMAIN_ROLE。"""
    return {str(d["id"]): primary_role(d.get("roles") or []) for d in load_domains(root)}


def _iter_catalog_controls(root: pathlib.Path):
    """列舉三個控制目錄中的每一筆控制 → (來源檔名, control_dict)。"""
    asvs_path = root / "config/catalogs/asvs-5.0-controls.yaml"
    if asvs_path.is_file():
        asvs = _load_yaml(asvs_path)
        for ch in asvs.get("chapters") or []:
            for c in (ch or {}).get("controls") or []:
                if isinstance(c, dict):
                    yield "config/catalogs/asvs-5.0-controls.yaml", c
        for c in asvs.get("vibesec_controls") or []:
            if isinstance(c, dict):
                yield "config/catalogs/asvs-5.0-controls.yaml", c

    llm_path = root / "config/catalogs/llm-top10-2025.yaml"
    if llm_path.is_file():
        llm = _load_yaml(llm_path)
        for c in llm.get("items") or []:
            if isinstance(c, dict):
                yield "config/catalogs/llm-top10-2025.yaml", c

    maestro_path = root / "config/catalogs/maestro-layers.yaml"
    if maestro_path.is_file():
        maestro = _load_yaml(maestro_path)
        for c in maestro.get("layers") or []:
            if isinstance(c, dict):
                yield "config/catalogs/maestro-layers.yaml", c


def load_control_domains(root: pathlib.Path = ROOT) -> tuple[dict[str, list[str]], dict[str, str]]:
    """讀取所有控制的領域對照 → ({control_id: [domain_id, ...]}, {exempt_control_id: reason})。"""
    mapping: dict[str, list[str]] = {}
    exempt: dict[str, str] = {}
    for _, c in _iter_catalog_controls(root):
        cid = c.get("id")
        if not isinstance(cid, str) or not cid:
            continue
        doms = c.get("domains")
        if isinstance(doms, list):
            mapping[cid] = [str(x) for x in doms]
            if not doms and isinstance(c.get("domains_exempt_reason"), str) and c["domains_exempt_reason"].strip():
                exempt[cid] = c["domains_exempt_reason"].strip()
    return mapping, exempt


def parse_docs09_table(text: str) -> list[dict]:
    """解析 docs/09-multi-model-review.md §8 的 14 領域覆蓋矩陣表格。"""
    m = re.search(r"^##\s+8\.\s+.*$", text, re.M)
    if not m:
        return []
    rest = text[m.end():]
    nxt = re.search(r"^##\s+\d+\.", rest, re.M)
    section = rest[:nxt.start()] if nxt else rest
    rows = []
    for ln in section.splitlines():
        s = ln.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 6 or not cells[0].isdigit():
            continue
        rows.append({
            "number": int(cells[0]),
            "doc_title": cells[1],
            "roles_doc": cells[4],
            "gates_doc": cells[5],
        })
    return rows


def validate_domains(root: pathlib.Path = ROOT, *, case_files=None) -> list[str]:
    """檢查領域目錄、評測案例、docs/09 §8 表格、各控制目錄的 domains 與 domains_exempt_reason 一致性。"""
    errs: list[str] = []
    dp = root / DOMAINS_REL
    if not dp.is_file():
        return [f"缺 {DOMAINS_REL}"]
    try:
        domains = load_domains(root)
    except Exception as e:
        return [f"{DOMAINS_REL} 無法解析：{type(e).__name__}: {e}"]

    if len(domains) != 14:
        errs.append(f"{DOMAINS_REL} 應有 14 個領域（得到 {len(domains)} 個）")
    numbers = [d.get("number") for d in domains]
    if numbers != list(range(1, len(domains) + 1)):
        errs.append(f"{DOMAINS_REL} 的 number 必須是連續 1..{len(domains)}（得到 {numbers}）")
    ids: set[str] = set()
    for d in domains:
        did = d.get("id")
        if not isinstance(did, str) or not did.strip():
            errs.append(f"{DOMAINS_REL} 有缺少 id 的領域條目")
            continue
        if did in ids:
            errs.append(f"{DOMAINS_REL} 領域 id 重複：{did}")
        ids.add(did)
        for r in d.get("roles") or []:
            rname = r.get("role") if isinstance(r, dict) else r
            if rname not in VALID_ROLES:
                errs.append(f"{DOMAINS_REL} {did} 的角色 {rname!r} 不合法")
        for g in d.get("gates") or []:
            if g not in VALID_GATES:
                errs.append(f"{DOMAINS_REL} {did} 的閘門 {g!r} 不合法")

    # 1. 評測案例的 domain 都在領域目錄裡
    cases_dir = root / "evals/cases"
    if cases_dir.is_dir():
        if case_files is None and (root / ".git").exists():
            import rule_refs
            tracked = set(rule_refs.tracked_files(root))
            case_files = [p for p in cases_dir.rglob("*.yaml") if p.relative_to(root).as_posix() in tracked]
        for p in sorted(cases_dir.rglob("*.yaml") if case_files is None else map(pathlib.Path, case_files)):
            try:
                c = _load_yaml(p)
            except Exception:
                continue
            dom = c.get("domain")
            if dom not in ids:
                errs.append(f"{p.relative_to(root)}：domain {dom!r} 不在 {DOMAINS_REL}")

    # 2. docs/09 §8 表格與領域目錄一致（編號、名稱、主責角色、主要閘門）
    doc09 = root / "docs/09-multi-model-review.md"
    if doc09.is_file():
        rows = parse_docs09_table(doc09.read_text(encoding="utf-8"))
        by_num = {r["number"]: r for r in rows}
        if len(rows) != len(domains):
            errs.append(f"docs/09 §8 表格應有 {len(domains)} 列（得到 {len(rows)} 列）")
        for d in domains:
            num = d.get("number")
            row = by_num.get(num)
            if row is None:
                errs.append(f"docs/09 §8 表格缺少第 {num} 列（{d.get('id')}）")
                continue
            want_title = str(d.get("doc_title") or "")
            want_roles = format_roles_doc(d.get("roles") or [])
            want_gates = "、".join(d.get("gates") or [])
            if row["doc_title"] != want_title:
                errs.append(f"docs/09 §8 第 {num} 列審查領域名稱不一致（表格 {row['doc_title']!r} vs 目錄 {want_title!r}）")
            if row["roles_doc"] != want_roles:
                errs.append(f"docs/09 §8 第 {num} 列主責角色不一致（表格 {row['roles_doc']!r} vs 目錄 {want_roles!r}）")
            if row["gates_doc"] != want_gates:
                errs.append(f"docs/09 §8 第 {num} 列主要閘門不一致（表格 {row['gates_doc']!r} vs 目錄 {want_gates!r}）")

    # 3. 每個控制目錄條目都要有合法的 domains；空清單必須有 domains_exempt_reason
    for rel, c in _iter_catalog_controls(root):
        cid = c.get("id")
        if "domains" not in c:
            errs.append(f"{rel} {cid}：缺少 domains 欄位")
            continue
        doms = c.get("domains")
        if not isinstance(doms, list):
            errs.append(f"{rel} {cid}：domains 必須是清單")
            continue
        bad = [x for x in doms if x not in ids]
        if bad:
            errs.append(f"{rel} {cid}：domains 含未知領域 {bad}（不在 {DOMAINS_REL}）")
        if not doms:
            reason = c.get("domains_exempt_reason")
            if not isinstance(reason, str) or not reason.strip():
                errs.append(f"{rel} {cid}：domains 為空清單時必須填寫 domains_exempt_reason")
    return errs


def selftest() -> list[str]:
    fails: list[str] = []
    errs = validate_domains(ROOT)
    if errs:
        fails.append(f"本 repo 的審查領域目錄與對照應通過檢查：{errs[:3]}")
    doms = load_domains(ROOT)
    if len(doms) != 14:
        fails.append(f"應有 14 個領域（得到 {len(doms)}）")
    drm = domain_role_map(ROOT)
    want_drm = {
        "application_architecture": "architecture", "data_integrity": "architecture", "ai_agent_security": "architecture",
        "error_handling": "appsec", "general_vulnerabilities": "appsec", "xss": "appsec", "csp": "appsec",
        "input_validation": "appsec", "authentication": "identity-authz", "authorization": "identity-authz",
        "secret_exposure": "identity-authz", "dependency": "supplychain-cicd", "build_supply_chain": "supplychain-cicd",
        "github_actions": "supplychain-cicd",
    }
    if drm != want_drm:
        fails.append(f"domain_role_map 與原 DOMAIN_ROLE 不符：{drm}")
    return fails


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        fs = selftest()
        for f in fs:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fs else f"失敗 {len(fs)} 項"))
        sys.exit(1 if fs else 0)
    errs = validate_domains(ROOT)
    for e in errs:
        print(f"ERR {e}")
    sys.exit(1 if errs else 0)
