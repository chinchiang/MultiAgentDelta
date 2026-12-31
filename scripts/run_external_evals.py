#!/usr/bin/env python3
"""外部真實樣本獨立評測執行器與清單驗證（#373）。

與 evals/cases/ 自編案例完全隔離、分開計分（絕不與自編 100% 混算）：
  python3 scripts/run_external_evals.py [--json reports/external-evals.json]
  python3 scripts/run_external_evals.py selftest
"""
from __future__ import annotations
import argparse, hashlib, json, math, pathlib, shutil, subprocess, sys, tempfile
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_REL = "evals/external/manifest.yaml"
ALLOWED_LICENSES = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0"})
ALLOWED_RUNNERS = frozenset({"semgrep", "g4-static"})


def wilson(k: int, n: int) -> list[float] | None:
    if n <= 0:
        return None
    z = 1.96
    p = k / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(mid - half, 4), round(mid + half, 4)]


def manifest_problems(
    root: pathlib.Path = ROOT,
    *,
    known_rules: set[str] | None = None,
    known_controls: set[str] | None = None,
) -> list[str]:
    """檢查 evals/external/manifest.yaml 的結構、授權白名單、catalog ID 與檔案 sha256（validate.py 呼叫）。"""
    errs: list[str] = []
    mp = root / MANIFEST_REL
    if not mp.is_file():
        return [f"缺少 {MANIFEST_REL}"]
    try:
        doc = yaml.safe_load(mp.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        return [f"{MANIFEST_REL} 無法解析：{type(e).__name__}"]
    if not isinstance(doc, dict) or not isinstance(doc.get("samples"), list) or not doc["samples"]:
        return [f"{MANIFEST_REL} 必須含非空 samples 清單"]
    ext_dir = mp.parent.resolve()
    seen_ids: set[str] = set()
    for idx, s in enumerate(doc["samples"], 1):
        if not isinstance(s, dict):
            errs.append(f"{MANIFEST_REL} samples[{idx}] 必須為物件")
            continue
        sid = str(s.get("id") or f"samples[{idx}]")
        if sid in seen_ids:
            errs.append(f"{MANIFEST_REL}: 重複樣本 ID {sid}")
        seen_ids.add(sid)
        lic = s.get("license")
        if lic not in ALLOWED_LICENSES:
            errs.append(f"{MANIFEST_REL} {sid}: 授權 {lic!r} 不在允許清單 {sorted(ALLOWED_LICENSES)}")
        if s.get("runner") not in ALLOWED_RUNNERS:
            errs.append(f"{MANIFEST_REL} {sid}: 未知 runner {s.get('runner')!r}")
        if not isinstance(s.get("should_flag"), bool):
            errs.append(f"{MANIFEST_REL} {sid}: should_flag 必須為布林值")
        rid, cid = s.get("rule_id"), s.get("control_id")
        if known_rules and rid not in known_rules:
            errs.append(f"{MANIFEST_REL} {sid}: rule_id {rid!r} 不在 catalogs")
        if known_controls and cid not in known_controls:
            errs.append(f"{MANIFEST_REL} {sid}: control_id {cid!r} 不在 catalogs")
        rel = s.get("path")
        if not isinstance(rel, str) or not rel.strip():
            errs.append(f"{MANIFEST_REL} {sid}: 缺 path")
            continue
        fp = (ext_dir / rel).resolve()
        if not fp.is_relative_to(ext_dir) or not fp.is_file():
            errs.append(f"{MANIFEST_REL} {sid}: 樣本檔 {rel} 不存在或越界")
            continue
        actual_sha = hashlib.sha256(fp.read_bytes()).hexdigest()
        if s.get("sha256") != actual_sha:
            errs.append(f"{MANIFEST_REL} {sid}: sha256 不符（宣告 {s.get('sha256')}，實際 {actual_sha}）")
    return errs


def score_results(rows: list[dict]) -> dict:
    """獨立計算外部樣本的 TP/FP/FN/TN、召回率、精確率與 Wilson 95% 區間（不與自編案例混算）。"""
    tp = sum(1 for r in rows if r["status"] == "TP")
    fp = sum(1 for r in rows if r["status"] == "FP")
    fn = sum(1 for r in rows if r["status"] == "FN")
    tn = sum(1 for r in rows if r["status"] == "TN")
    untested = sum(1 for r in rows if r["status"] == "untested")
    incomplete = sum(1 for r in rows if r["status"] == "incomplete")
    recall_n = tp + fn
    prec_n = tp + fp
    return {
        "benchmark": "external_samples",
        "total": len(rows),
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "untested": untested, "incomplete": incomplete,
        "recall": round(tp / recall_n, 4) if recall_n else None,
        "recall_n": recall_n,
        "recall_95_interval": wilson(tp, recall_n),
        "precision": round(tp / prec_n, 4) if prec_n else None,
        "precision_n": prec_n,
        "precision_95_interval": wilson(tp, prec_n),
        "results": rows,
    }


def _run_semgrep_sample(sample_file: pathlib.Path, rule_id: str, root: pathlib.Path) -> tuple[bool | None, str | None]:
    if shutil.which("semgrep") is None:
        return None, "semgrep 未安裝"
    with tempfile.TemporaryDirectory() as td:
        dst = pathlib.Path(td) / sample_file.name
        shutil.copy2(sample_file, dst)
        proc = subprocess.run(
            ["semgrep", "--config", str(root / "config/semgrep/vibesec-rules.yaml"), "--json", "--quiet", str(dst)],
            capture_output=True, text=True, encoding="utf-8", timeout=120,
        )
        if proc.returncode not in (0, 1):
            return None, f"semgrep exit {proc.returncode}"
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            return None, "semgrep 輸出無法解析"
        matched = False
        for res in data.get("results") or []:
            meta_rid = ((res.get("extra") or {}).get("metadata") or {}).get("vibesec_rule_id")
            check_id = str(res.get("check_id") or "")
            if meta_rid == rule_id or check_id.endswith(rule_id):
                matched = True
                break
        return matched, None


def run_all(root: pathlib.Path = ROOT) -> dict:
    errs = manifest_problems(root)
    if errs:
        raise ValueError("外部樣本清單無效：" + "；".join(errs))
    mp = root / MANIFEST_REL
    doc = yaml.safe_load(mp.read_text(encoding="utf-8"))
    rows: list[dict] = []
    for s in doc["samples"]:
        fp = mp.parent / s["path"]
        flagged, err = _run_semgrep_sample(fp, s["rule_id"], root)
        if err is not None or flagged is None:
            st = "untested" if "未安裝" in (err or "") else "incomplete"
        else:
            want = s["should_flag"]
            st = ("TP" if flagged else "FN") if want else ("FP" if flagged else "TN")
        rows.append({"id": s["id"], "pair_id": s["pair_id"], "rule_id": s["rule_id"], "should_flag": s["should_flag"],
                     "flagged": flagged, "status": st, **({"reason": err} if err else {})})
    return score_results(rows)


def selftest() -> list[str]:
    fails: list[str] = []
    errs = manifest_problems(ROOT)
    if errs:
        fails.append(f"repo manifest 應通過（得到 {errs}）")
    sc = score_results([
        {"id": "a", "status": "TP"}, {"id": "b", "status": "TN"},
        {"id": "c", "status": "FN"}, {"id": "d", "status": "FP"},
    ])
    if sc["recall"] != 0.5 or sc["precision"] != 0.5 or sc["recall_95_interval"] is None:
        fails.append(f"score_results 計算錯誤：{sc}")
    return fails


def main(argv=None) -> int:
    if argv is None and sys.argv[1:2] == ["selftest"]:
        fs = selftest()
        for f in fs:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fs else f"失敗 {len(fs)} 項"))
        return 1 if fs else 0
    ap = argparse.ArgumentParser(description="外部真實樣本獨立評測（#373）")
    ap.add_argument("--json", type=pathlib.Path, default=None, help="輸出 JSON 路徑")
    a = ap.parse_args(argv)
    try:
        rep = run_all(ROOT)
    except ValueError as e:
        print(f"錯誤：{e}", file=sys.stderr)
        return 2
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"external_evals: total={rep['total']} TP={rep['TP']} FP={rep['FP']} FN={rep['FN']} TN={rep['TN']} "
          f"untested={rep['untested']} recall={rep['recall']} precision={rep['precision']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
