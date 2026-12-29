#!/usr/bin/env python3
"""Nightly G1 閘門結果組裝（#350）：把 nightly g1-full 與 g1-attest 各檢查摘要合併成一份符合 schema 的 G1 gate JSON。

涵蓋檢查：
  - KEV（g1-kev.json，vibesec-g1-kev → ASVS5-V15.2、VS-G1-SBOM）
  - 維護狀態（g1-maintenance.json，vibesec-g1-maintenance → ASVS5-V15.2）
  - SBOM 來源證明（g1-provenance.json，vibesec-g1-provenance → ASVS5-V15.1、VS-G1-SBOM）
  - Grype／Trivy 全量 SARIF 存在性（grype / trivy → VS-G1-SBOM）

任一檢查摘要缺席、無法解析或自報 incomplete → 對應控制記為 untested、G1 為 incomplete（AGENTS.md 規則 2）。
只用來產出報告彙整的 G1 gate JSON，不改變既有掃描 job 的行為；退出碼：0 = 寫出 gate JSON；2 = 參數或寫檔失敗。
"""
from __future__ import annotations
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import gate_result  # noqa: E402
import sarif_gate   # noqa: E402

G1_NIGHTLY_CONTROLS = ("VS-G1-SBOM", "ASVS5-V15.2", "ASVS5-V15.1")
_STRICTNESS = {"fail": 3, "untested": 2, "pass": 1}

CHECK_SPECS = (
    ("kev", "KEV", "vibesec-g1-kev", ("ASVS5-V15.2", "VS-G1-SBOM")),
    ("maintenance", "維護狀態", "vibesec-g1-maintenance", ("ASVS5-V15.2",)),
    ("provenance", "SBOM 來源證明", "vibesec-g1-provenance", ("ASVS5-V15.1", "VS-G1-SBOM")),
)


def _read_json(path: pathlib.Path | None) -> tuple[dict | None, str | None]:
    if path is None:
        return None, "未提供檔案路徑"
    if not path.is_file():
        return None, f"{path} 不存在"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, f"{path} 無法解析（{type(e).__name__}）"
    return (data, None) if isinstance(data, dict) else (None, f"{path} 不是 JSON 物件")


def _read_sarif_ok(path: pathlib.Path | None, label: str) -> tuple[bool, str | None]:
    if path is None:
        return False, f"未提供 {label} SARIF 路徑"
    results, err = sarif_gate.read_sarif(path)
    if results is None:
        return False, err or f"{label} SARIF 缺席或無法解析"
    if err:
        return False, f"{label}：{err}"
    return True, None


def _merge_cov(states: dict[str, tuple[str, list[str]]], cid: str, state: str, reason: str | None) -> None:
    cur_state, cur_reasons = states.get(cid, ("pass", []))
    new_state = state if _STRICTNESS[state] > _STRICTNESS[cur_state] else cur_state
    if reason and reason not in cur_reasons:
        cur_reasons = [*cur_reasons, reason]
    states[cid] = (new_state, cur_reasons)


def build_g1_gate(checks: dict[str, tuple[dict | None, str | None]],
                  sarifs: dict[str, tuple[bool, str | None]],
                  *, mode: str = "enforce", risk_tier: str = "L3", commit: str | None = None,
                  started_at: str | None = None) -> dict:
    """純函式（不碰檔案系統）：合併 nightly G1 各檢查摘要與 SARIF 存在狀態 → G1 gate JSON。"""
    run = gate_result.GateRun("G1", controls=G1_NIGHTLY_CONTROLS, mode=mode, risk_tier=risk_tier,
                              scope="full", commit=commit, started_at=started_at)
    cov_states: dict[str, tuple[str, list[str]]] = {}
    blocking_total = 0
    advisory_total = 0

    for key, label, tool_name, cids in CHECK_SPECS:
        data, problem = checks.get(key, (None, f"缺少 {label} 摘要"))
        if data is None:
            why = f"{label}摘要缺席（{problem}）"
            run.tool(tool_name, "missing")
            run.problem(why)
            for cid in cids:
                _merge_cov(cov_states, cid, "untested", why)
            continue
        status = data.get("status")
        reason = data.get("status_reason")
        fc = data.get("findings_count") if isinstance(data.get("findings_count"), dict) else {}
        blk = int(fc.get("blocking") or 0)
        adv = int(fc.get("advisory") or 0)
        if status == "incomplete":
            why = f"{label}未完成：{reason or '狀態 incomplete'}"
            run.tool(tool_name, "error")
            run.problem(why)
            for cid in cids:
                _merge_cov(cov_states, cid, "untested", why)
        else:
            run.tool(tool_name, "ran", exit_code=0)
            blocking_total += blk
            advisory_total += adv
            st = "fail" if (status == "fail" or blk > 0) else "pass"
            for cid in cids:
                _merge_cov(cov_states, cid, st, reason if st == "fail" else None)

    for key, tool_name in (("grype", "grype"), ("trivy", "trivy")):
        ok, problem = sarifs.get(key, (False, f"缺少 {tool_name} SARIF"))
        if ok:
            run.tool(tool_name, "ran", exit_code=0)
            _merge_cov(cov_states, "VS-G1-SBOM", "pass", None)
        else:
            why = f"{tool_name} SARIF 不可用（{problem}）"
            run.tool(tool_name, "missing")
            run.problem(why)
            _merge_cov(cov_states, "VS-G1-SBOM", "untested", why)

    for cid in G1_NIGHTLY_CONTROLS:
        st, reasons = cov_states.get(cid, ("untested", ["未回報"]))
        run.cover(cid, st, "；".join(reasons) if reasons else None)
    run.count(blocking=blocking_total, advisory=advisory_total)
    return run.result()


def selftest() -> list[str]:
    from jsonschema import Draft202012Validator
    schema = Draft202012Validator(
        json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")),
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )
    fails: list[str] = []
    ok_sum = {"status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 0}}
    g_pass = build_g1_gate(
        {"kev": (ok_sum, None), "maintenance": (ok_sum, None), "provenance": (ok_sum, None)},
        {"grype": (True, None), "trivy": (True, None)},
        commit="0" * 40,
    )
    if list(schema.iter_errors(g_pass)) or g_pass["status"] != "pass":
        fails.append(f"全數通過應為 pass：{g_pass['status']} {list(schema.iter_errors(g_pass))[:1]}")

    # 任一檢查摘要缺席 → 對應控制 untested、G1 incomplete
    g_miss = build_g1_gate(
        {"kev": (ok_sum, None), "maintenance": (None, "g1-maintenance.json 不存在"), "provenance": (ok_sum, None)},
        {"grype": (True, None), "trivy": (True, None)},
        commit="0" * 40,
    )
    cov_miss = {c["control_id"]: c["state"] for c in g_miss["coverage"]}
    if list(schema.iter_errors(g_miss)) or g_miss["status"] != "incomplete" or cov_miss.get("ASVS5-V15.2") != "untested":
        fails.append(f"缺 maintenance 摘要應為 incomplete 且 ASVS5-V15.2 untested：{g_miss['status']} {cov_miss}")
    return fails


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0

    ap = argparse.ArgumentParser(description="合併 nightly G1 各檢查摘要為一份 G1 gate JSON（#350）", allow_abbrev=False)
    ap.add_argument("--kev", type=pathlib.Path)
    ap.add_argument("--maintenance", type=pathlib.Path)
    ap.add_argument("--provenance", type=pathlib.Path)
    ap.add_argument("--grype-sarif", type=pathlib.Path)
    ap.add_argument("--trivy-sarif", type=pathlib.Path)
    ap.add_argument("--commit")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0

    from vibesec_policy import load_policy
    policy, _ = load_policy(ROOT)
    mode = policy.mode if policy else "enforce"
    risk_tier = policy.risk_tier if policy else "L3"
    checks = {
        "kev": _read_json(a.kev),
        "maintenance": _read_json(a.maintenance),
        "provenance": _read_json(a.provenance),
    }
    sarifs = {
        "grype": _read_sarif_ok(a.grype_sarif, "grype"),
        "trivy": _read_sarif_ok(a.trivy_sarif, "trivy"),
    }
    gate = build_g1_gate(checks, sarifs, mode=mode, risk_tier=risk_tier, commit=a.commit or None)
    try:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(gate, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError as e:
        print(f"nightly_g1_gate：寫檔失敗（{type(e).__name__}: {e}）", file=sys.stderr)
        return 2
    print(f"nightly_g1_gate：寫出 {a.out}（status={gate['status']}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
