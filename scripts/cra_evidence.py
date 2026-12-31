#!/usr/bin/env python3
"""EU CRA（Regulation (EU) 2024/2847）發布時「無已知可利用漏洞證明」證據清單產生器（#394）。

用法：
  python3 -I scripts/cra_evidence.py --commit <40-hex> --release-tag <tag> \
      --sbom <sbom.cdx.json> --findings <findings.json> \
      --gate G1=<g1-gate.json> --gate G3=<g3-gate.json> --gate G5=<g5-gate.json> \
      --out reports/cra-evidence-manifest.json
  python3 scripts/cra_evidence.py selftest

判定規則（fail-closed，AGENTS.md 規則 2、規則 4）：
  - 必備產物（SBOM、findings.json、G1／G3／G5 gate JSON）任一缺席或無法解析，或任一閘門狀態為
    incomplete／pending／untested（G5 允許明確宣告的 not_applicable）→ verdict: incomplete（絕不宣稱無已知漏洞）。
  - 存在任何未反駁（validation_status != 'refuted'）的 KEV 命中（kev: true）或 blocking 發現，或任一閘門為 fail → verdict: fail。
  - 其餘（所有必備產物齊全、閘門皆完成且 0 筆未反駁 KEV 與 0 筆 blocking 發現）→ verdict: pass。
  - CVSS v4.0／EPSS／KEV 分欄原樣保留，不做任何合成分數計算（規則 4）。
退出碼：0 = pass；1 = fail；2 = incomplete 或參數錯誤。
"""
from __future__ import annotations
import argparse, datetime, hashlib, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REQUIRED_GATES = ("G1", "G3", "G5")
REGULATION = "EU CRA (Regulation (EU) 2024/2847) Annex I Part I"
RETENTION_NOTE = "CI artifact 預設保存 90 天；EU CRA 要求技術文件（含 SBOM 與本證據包）須由企業另行歸檔保存至少 10 年或產品支援期間（取較長者）"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def _file_ref(path: pathlib.Path | None) -> tuple[dict, dict | None, str | None]:
    if path is None or not path.is_file():
        return {"path": str(path) if path else None, "present": False, "sha256": None}, None, "檔案缺席"
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return {"path": str(path), "present": True, "sha256": digest}, None, "不是 JSON 物件"
    except (UnicodeDecodeError, ValueError) as e:
        return {"path": str(path), "present": True, "sha256": digest}, None, f"無法解析 JSON（{type(e).__name__}）"
    return {"path": str(path), "present": True, "sha256": digest}, data, None


def _finding_summary(f: dict) -> dict:
    return {
        "id": str(f.get("id") or ""),
        "gate": str(f.get("gate") or ""),
        "rule_id": str(f.get("rule_id") or ""),
        "cve": f.get("cve"),
        "cvss_version": f.get("cvss_version"),
        "cvss_vector": f.get("cvss_vector"),
        "cvss_score": f.get("cvss_score"),
        "epss": f.get("epss"),
        "epss_date": f.get("epss_date"),
        "kev": f.get("kev"),
        "kev_date": f.get("kev_date"),
        "validation_status": str(f.get("validation_status") or "pending"),
        "policy_tier": str(f.get("policy_tier") or "advisory"),
    }


def build_manifest(
    *,
    commit: str,
    release_tag: str,
    sbom_path: pathlib.Path | None,
    findings_path: pathlib.Path | None,
    gate_paths: dict[str, pathlib.Path | None],
    generated_at: str | None = None,
) -> dict:
    if not COMMIT_RE.match(commit):
        raise ValueError(f"commit 必須為完整 40 碼小寫 hex（得到 {commit!r}）")
    if not release_tag or not release_tag.strip():
        raise ValueError("release_tag 不得為空")
    gen_at = generated_at or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()

    incomplete_reasons: list[str] = []
    fail_reasons: list[str] = []

    sbom_ref, sbom_doc, sbom_err = _file_ref(sbom_path)
    if sbom_err or sbom_doc is None:
        incomplete_reasons.append(f"SBOM：{sbom_err}")

    findings_ref, findings_doc, findings_err = _file_ref(findings_path)
    if findings_err or findings_doc is None:
        incomplete_reasons.append(f"findings.json：{findings_err}")

    gate_refs: dict[str, dict] = {}
    gate_statuses: dict[str, str | None] = {}
    tools: list[dict] = []
    for g in REQUIRED_GATES:
        g_ref, g_doc, g_err = _file_ref(gate_paths.get(g))
        gate_refs[g] = g_ref
        if g_err or g_doc is None:
            gate_statuses[g] = None
            incomplete_reasons.append(f"{g} gate JSON：{g_err}")
            continue
        st = g_doc.get("status")
        gate_statuses[g] = str(st) if st is not None else None
        for t in g_doc.get("tools") or []:
            if isinstance(t, dict) and t.get("name"):
                tools.append({"gate": g, "name": str(t["name"]), "version": t.get("version")})
        if st == "fail":
            fail_reasons.append(f"{g} 閘門狀態為 fail")
        elif st == "pass" or (g == "G5" and st == "not_applicable"):
            pass
        else:
            incomplete_reasons.append(f"{g} 閘門狀態為 {st!r}（未完成）")

    blocking_list: list[dict] = []
    kev_list: list[dict] = []
    exceptions_list: list[dict] = []
    advisory_count = 0

    for f in (findings_doc or {}).get("findings") or []:
        if not isinstance(f, dict):
            continue
        if f.get("validation_status") == "refuted":
            continue
        if f.get("policy_tier") == "blocking":
            blocking_list.append(_finding_summary(f))
        else:
            advisory_count += 1
        if f.get("kev") is True:
            kev_list.append(_finding_summary(f))
        exc = f.get("exception")
        if isinstance(exc, dict):
            exceptions_list.append({
                "finding_id": str(f.get("id") or ""),
                "rule_id": str(f.get("rule_id") or ""),
                "path_glob": str(exc.get("path_glob") or ""),
                "reason": str(exc.get("reason") or ""),
                "approved_by": str(exc.get("approved_by") or ""),
                "expires": str(exc.get("expires") or ""),
            })

    if blocking_list:
        fail_reasons.append(f"存在 {len(blocking_list)} 筆未反駁 blocking 發現")
    if kev_list:
        fail_reasons.append(f"存在 {len(kev_list)} 筆未反駁 KEV 命中")

    if incomplete_reasons:
        verdict = "incomplete"
        reason = "證據不完整，不得宣稱無已知可利用漏洞（規則 2）：" + "；".join(incomplete_reasons)
    elif fail_reasons:
        verdict = "fail"
        reason = "未通過無已知可利用漏洞檢核：" + "；".join(fail_reasons)
    else:
        verdict = "pass"
        reason = f"所有必備產物與閘門（G1/G3/G5）皆完成，0 筆未反駁 KEV、0 筆 blocking 發現（advisory {advisory_count} 筆、核准例外 {len(exceptions_list)} 筆）"

    return {
        "schema_version": 1,
        "regulation": REGULATION,
        "release_tag": release_tag.strip(),
        "commit": commit,
        "generated_at": gen_at,
        "verdict": verdict,
        "verdict_reason": reason,
        "artifacts": {
            "sbom": sbom_ref,
            "findings": findings_ref,
            "gates": gate_refs,
        },
        "gate_statuses": gate_statuses,
        "summary": {
            "blocking_unrebutted": len(blocking_list),
            "kev_unrebutted": len(kev_list),
            "advisory_unrebutted": advisory_count,
            "active_exceptions": len(exceptions_list),
        },
        "blocking_findings": blocking_list,
        "kev_findings": kev_list,
        "active_exceptions": exceptions_list,
        "tools": tools,
        "retention_note": RETENTION_NOTE,
    }


def selftest() -> list[str]:
    import tempfile
    fails: list[str] = []
    commit = "a" * 40
    with tempfile.TemporaryDirectory() as d:
        t = pathlib.Path(d)
        sbom = t / "sbom.cdx.json"
        sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.5"}', encoding="utf-8")
        findings = t / "findings.json"
        findings.write_text('{"findings":[]}', encoding="utf-8")
        gates = {}
        for g in REQUIRED_GATES:
            p = t / f"{g}.json"
            p.write_text(json.dumps({"gate": g, "status": "pass", "tools": [{"name": "t", "version": "1.0"}]}), encoding="utf-8")
            gates[g] = p
        m = build_manifest(commit=commit, release_tag="v1.0.0", sbom_path=sbom, findings_path=findings, gate_paths=gates)
        if m["verdict"] != "pass":
            fails.append(f"全綠應為 pass（得到 {m['verdict']}）")
        m_inc = build_manifest(commit=commit, release_tag="v1.0.0", sbom_path=t / "missing.json", findings_path=findings, gate_paths=gates)
        if m_inc["verdict"] != "incomplete":
            fails.append(f"缺 SBOM 應為 incomplete（得到 {m_inc['verdict']}）")
        findings.write_text(json.dumps({"findings": [{"id": "VS-20261231-12345678", "gate": "G1", "rule_id": "vibesec.g1.kev-hit",
                                                      "kev": True, "policy_tier": "blocking", "validation_status": "pending"}]}), encoding="utf-8")
        m_fail = build_manifest(commit=commit, release_tag="v1.0.0", sbom_path=sbom, findings_path=findings, gate_paths=gates)
        if m_fail["verdict"] != "fail":
            fails.append(f"有 KEV 應為 fail（得到 {m_fail['verdict']}）")
    return fails


def main(argv=None) -> int:
    if argv is None and sys.argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="EU CRA 發布證據清單產生器（#394）")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--release-tag", required=True)
    ap.add_argument("--sbom", type=pathlib.Path, default=None)
    ap.add_argument("--findings", type=pathlib.Path, default=None)
    ap.add_argument("--gate", action="append", default=[], help="G1=<path>、G3=<path>、G5=<path>")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    a = ap.parse_args(argv)
    gate_paths: dict[str, pathlib.Path | None] = {g: None for g in REQUIRED_GATES}
    for spec in a.gate:
        k, sep, v = spec.partition("=")
        if sep and k in gate_paths and v:
            gate_paths[k] = pathlib.Path(v)
    try:
        manifest = build_manifest(
            commit=a.commit,
            release_tag=a.release_tag,
            sbom_path=a.sbom,
            findings_path=a.findings,
            gate_paths=gate_paths,
        )
    except ValueError as e:
        print(f"錯誤：{e}", file=sys.stderr)
        return 2
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"cra_evidence: verdict={manifest['verdict']} ({manifest['verdict_reason']}) -> {a.out}")
    return {"pass": 0, "fail": 1, "incomplete": 2}[manifest["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
