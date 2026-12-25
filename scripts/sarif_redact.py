#!/usr/bin/env python3
"""VibeSec：SARIF 的祕密遮罩（AGENTS.md 規則 7：報告中的祕密只保留遮罩與指紋；#536、#564）。只用標準函式庫：
nightly 與 pr-gates 的 semgrep 容器沒有 PyYAML，原始 SARIF 必須在那裡改寫完才能上傳。

  python3 -I scripts/sarif_redact.py --in <原始 SARIF> --out <改寫後的 SARIF>
  python3 scripts/sarif_redact.py selftest

改寫規則（報告彙整 build_reports.py 的 vibesec.sarif 用同一份函式）：
  - 所有 run 都遞迴移除 snippet 與 contextRegion（STRIP_KEYS），不論規則：非祕密規則的片段也可能碰巧框到金鑰。
    位置（路徑、行列）保留，code scanning 照樣標得到行。
  - 祕密類 result 的 message（含 relatedLocations、codeFlows 內的 message）改成「<規則 ID>（原文已移除，AGENTS.md 規則 7）」。
  - CLI（原始 SARIF，沒有 cwe-map 可查）認定祕密類的方式：工具規則 ID 或 vibesec_rule_id 以 SECRET_RULE_PREFIXES 開頭，
    或含 `.vibesec.g2.`（semgrep 把設定檔路徑接在規則 ID 前面，例如 tmp.semgrep-rules.vibesec.g2.hardcoded-llm-key），
    或規則的 properties.tags 含 SECRET_CWES（寫死憑證類 CWE：semgrep SARIF 不帶 metadata，只有 tags）。
    build_reports 另外加上 cwe-map 中 gate: G2 的規則（needs_redaction）。
CLI 失敗（讀不到、不是有效 SARIF、寫檔失敗）→ 不寫出 --out（先寫暫存檔再改名）、印 ::error::、退出碼 2。
呼叫端不得改傳原始 SARIF：沒有改寫後的 SARIF，閘門就是 incomplete（AGENTS.md 規則 2）。
"""
from __future__ import annotations
import argparse
import json
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sarif_notifications  # noqa: E402  檔案、JSON、runs 的結構檢查只有一份（只用標準函式庫）

SECRET_RULE_PREFIXES = ("vibesec.g2.", "gitleaks:")   # 對到這些規則的 result 是祕密類（#536）
SECRET_RULE_INFIX = ".vibesec.g2."                    # semgrep 的規則 ID 帶設定檔路徑前綴（#564 實測）
SECRET_CWES = frozenset({"CWE-798"})   # 寫死的憑證（只用 config/catalogs/cwe-map.yaml 有的 ID，AGENTS.md 規則 3）
STRIP_KEYS = frozenset({"snippet", "contextRegion"})  # 所有 run 都移除（#536：非祕密規則的片段也可能碰巧框到金鑰）
REMOVED = "原文已移除，AGENTS.md 規則 7"


def run_rules(run) -> list[dict]:
    """run 的 tool.driver.rules（只留 dict；形狀不對時為空清單）。"""
    tool = run.get("tool") if isinstance(run, dict) else None
    rules = ((tool.get("driver") or {}).get("rules") if isinstance(tool, dict) and isinstance(tool.get("driver"), dict) else None)
    return [x for x in rules if isinstance(x, dict)] if isinstance(rules, list) else []


def referenced_rule(result: dict, rules: list[dict]) -> dict:
    """result 指到的 tool.driver.rules 條目：依 ruleId／rule.id 比對 id，否則依 ruleIndex／rule.index 取位置
    （SARIF 2.1.0 §3.27.5–§3.27.7：三種寫法擇一即可）；找不到 → {}。"""
    ref = result.get("rule") if isinstance(result.get("rule"), dict) else {}
    by_id = {x.get("id"): x for x in rules if isinstance(x.get("id"), str) and x.get("id")}
    for rid in (result.get("ruleId"), ref.get("id")):
        if isinstance(rid, str) and rid in by_id:
            return by_id[rid]
    for idx in (result.get("ruleIndex"), ref.get("index")):
        if isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < len(rules):
            return rules[idx]
    return {}


def reported_rule_id(result: dict, rules: list[dict]) -> str:
    """result 的工具規則 ID：ruleId，否則 rule.id，否則 ruleIndex／rule.index 指到的 tool.driver.rules 條目的 id（#584：
    以前只讀 ruleId，只帶 ruleIndex 的結果被歸成「<tool>:」→ advisory）。都解析不出來 → 空字串（read_sarif 記為未完成）。"""
    ref = result.get("rule") if isinstance(result.get("rule"), dict) else {}
    for rid in (result.get("ruleId"), ref.get("id"), referenced_rule(result, rules).get("id")):
        if isinstance(rid, str) and rid:
            return rid
    return ""


def declared_rule_id(result: dict, rules: list[dict]) -> str | None:
    """result 自帶的 vibesec 規則 ID：result 或它的 rule（referenced_rule）的 properties.vibesec_rule_id
    （或 properties.metadata.vibesec_rule_id）。rules 是 run_rules(run)。read_sarif 與報告彙整的遮罩共用這一份。"""
    rule = referenced_rule(result, rules)
    vid = None
    for props in (result.get("properties"), rule.get("properties")):
        if isinstance(props, dict):
            md = props.get("metadata") if isinstance(props.get("metadata"), dict) else {}
            vid = vid or props.get("vibesec_rule_id") or md.get("vibesec_rule_id")
    return vid if isinstance(vid, str) else None


def strip(value):
    """遞迴移除 STRIP_KEYS（不論出現在 region、relatedLocations、codeFlows 或其他位置）。回傳新物件。"""
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in STRIP_KEYS}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def redact_messages(value, label: str):
    """results 內所有 message（result、relatedLocations、codeFlows…）改成固定文字：工具的訊息可能帶祕密原文。"""
    if isinstance(value, dict):
        return {k: ({"text": f"{label}（{REMOVED}）" if label else f"（{REMOVED}）"} if k == "message" else redact_messages(v, ""))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact_messages(v, label) for v in value]
    return value


def prefixed_rule(rule_id) -> bool:
    """規則 ID 是否是祕密類：以 SECRET_RULE_PREFIXES 開頭，或含 SECRET_RULE_INFIX（semgrep 的設定檔路徑前綴）。
    （名稱不含 secret：CodeQL 會把這類函式的回傳值當成敏感資料，#208）"""
    return isinstance(rule_id, str) and (rule_id.startswith(SECRET_RULE_PREFIXES) or SECRET_RULE_INFIX in rule_id)


def _cwe_tags(rule: dict) -> set[str]:
    props = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
    tags = props.get("tags") if isinstance(props.get("tags"), list) else []
    return {t.strip().split(":", 1)[0].upper() for t in tags if isinstance(t, str)}


def raw_result_flagged(result: dict, rules: list[dict]) -> bool:
    """原始 SARIF 的 result 是否要遮 message（見模組說明；沒有 cwe-map 可查，CLI 用）。"""
    if any(prefixed_rule(rid) for rid in (reported_rule_id(result, rules), declared_rule_id(result, rules))):
        return True
    return bool(_cwe_tags(referenced_rule(result, rules)) & SECRET_CWES)


def redact_run(run: dict, flagged) -> dict:
    """移除所有 snippet／contextRegion；flagged(result, rules) 為真的 result 的 message 改成「<規則 ID>（原文已移除…）」。
    回傳新物件，不改輸入。"""
    rules = run_rules(run)
    out = strip(run)
    if isinstance(out.get("results"), list):
        out["results"] = [redact_messages(r, reported_rule_id(r, rules)) if isinstance(r, dict) and flagged(r, rules) else r
                          for r in out["results"]]
    return out


def redact_doc(doc: dict) -> dict:
    """整份原始 SARIF：每個 run 照 redact_run（祕密類由 raw_result_flagged 判斷）。不是物件的 run 原樣保留
    （由讀的一方記成未完成，不在這裡丟掉）。"""
    out = strip(doc)
    out["runs"] = [redact_run(r, raw_result_flagged) if isinstance(r, dict) else strip(r) for r in doc.get("runs") or []]
    return out


def rewrite(src: pathlib.Path, dst: pathlib.Path) -> str | None:
    """讀 src、改寫、原子寫入 dst。成功 → None；失敗 → 原因（dst 不寫出；src 不變）。"""
    doc, problem = sarif_notifications.load(src)
    if doc is None:
        return problem or f"{src} 無法讀取"
    try:
        text = json.dumps(redact_doc(doc), ensure_ascii=False, indent=2)
        dst.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dst.parent, prefix=".sarif-redact-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            # mkstemp 建出 0600：nightly 的 semgrep 在容器內以 root 寫檔，runner 主機的 hashFiles 讀不到就整步失敗
            os.chmod(tmp, 0o644)   # 內容已遮罩
            os.replace(tmp, dst)
        except BaseException:
            pathlib.Path(tmp).unlink(missing_ok=True)
            raise
    except (OSError, ValueError, TypeError, RecursionError) as e:
        return f"寫入 {dst} 失敗（{type(e).__name__}）"
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--in", dest="src", required=True, type=pathlib.Path, help="原始 SARIF")
    ap.add_argument("--out", required=True, type=pathlib.Path, help="改寫後的 SARIF（失敗時不寫出）")
    a = ap.parse_args(argv)
    if a.src.resolve() == a.out.resolve():
        print("::error::--in 與 --out 不得是同一個檔案（原始 SARIF 不留在要上傳的位置）", file=sys.stderr)
        return 2
    problem = rewrite(a.src, a.out)
    if problem:
        print(f"::error::SARIF 遮罩失敗：{problem} → 不產生 {a.out}（incomplete）", file=sys.stderr)
        return 2
    print(f"已遮罩 {a.out}（snippet／contextRegion 移除、祕密類 message 改寫）")
    return 0


def selftest() -> list[str]:
    import contextlib, copy, io
    fails: list[str] = []
    fake = "sk-proj-" + "Zz9" * 16   # 假金鑰（測試用，不是真的）
    region = {"startLine": 1, "startColumn": 15, "endLine": 1, "endColumn": 71, "snippet": {"text": f'K = "{fake}"'}}
    loc = {"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": region,
                                "contextRegion": {"startLine": 1, "endLine": 2, "snippet": {"text": fake}}}}
    doc = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep", "rules": [
            {"id": "tmp.cfg.vibesec.g2.hardcoded-llm-key", "properties": {"tags": ["CWE-798", "security"]}},
            {"id": "python.lang.security.audit.eval", "properties": {"tags": ["CWE-95: Eval Injection"]}},
            {"id": "generic.secrets.detected-x", "properties": {"tags": ["CWE-798: Use of Hard-coded Credentials"]}},
        ]}},
        "results": [
            {"ruleId": "tmp.cfg.vibesec.g2.hardcoded-llm-key", "message": {"text": f"found {fake}"}, "locations": [loc],
             "relatedLocations": [{"message": {"text": fake}, "physicalLocation": {"region": dict(region)}}]},
            {"ruleId": "python.lang.security.audit.eval", "message": {"text": "eval 不安全"}, "locations": [copy.deepcopy(loc)]},
            {"ruleIndex": 2, "message": {"text": f"x {fake}"}, "locations": [copy.deepcopy(loc)]},
            {"ruleId": "other", "properties": {"vibesec_rule_id": "vibesec.g2.hardcoded-secret"}, "message": {"text": fake}},
            "不是物件",
        ]}]}
    orig = copy.deepcopy(doc)
    out = redact_doc(doc)
    blob = json.dumps(out, ensure_ascii=False)
    if fake in blob:
        fails.append("redact_doc：改寫後仍含假金鑰原文")
    if doc != orig:
        fails.append("redact_doc：不得改動輸入")
    if "snippet" in blob or "contextRegion" in blob:
        fails.append("redact_doc：snippet／contextRegion 必須全部移除")
    rs = out["runs"][0]["results"]
    keep = {k: v for k, v in region.items() if k != "snippet"}
    if rs[1]["message"]["text"] != "eval 不安全" or rs[1]["locations"][0]["physicalLocation"]["region"] != keep \
            or rs[1]["locations"][0]["physicalLocation"]["artifactLocation"] != {"uri": "app.py"}:
        fails.append("redact_doc：非祕密規則的 message 與位置（路徑、行列）不變")
    if rs[0]["message"]["text"] != f"tmp.cfg.vibesec.g2.hardcoded-llm-key（{REMOVED}）" \
            or rs[0]["relatedLocations"][0]["message"]["text"] != f"（{REMOVED}）":
        fails.append("redact_doc：semgrep 路徑前綴的 vibesec.g2 規則要改寫 message（含 relatedLocations）")
    if not rs[2]["message"]["text"].startswith("generic.secrets.detected-x（"):
        fails.append("redact_doc：只帶 ruleIndex、tags 含 CWE-798 的 result 要改寫 message")
    if rs[3]["message"]["text"] != f"other（{REMOVED}）":
        fails.append("redact_doc：properties.vibesec_rule_id 是 vibesec.g2.* 的 result 要改寫 message")
    if rs[4] != "不是物件":
        fails.append("redact_doc：不是物件的 result 原樣保留（讀的一方記為未完成）")
    for rid, want in (("vibesec.g2.hardcoded-secret", True), ("gitleaks:aws", True), ("a.b.vibesec.g2.hardcoded-llm-key", True),
                      ("vibesec.g3.sql-string-concat", False), ("myvibesec.g2x", False), (None, False)):
        if prefixed_rule(rid) is not want:
            fails.append(f"prefixed_rule({rid!r}) 應為 {want}")
    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        src, dst = D / "raw.sarif", D / "out/semgrep.sarif"
        src.write_text(json.dumps(doc), encoding="utf-8")
        if rewrite(src, dst) is not None or fake in dst.read_text(encoding="utf-8") \
                or json.loads(src.read_text(encoding="utf-8")) != orig:
            fails.append("rewrite：寫出改寫後的檔案、原始檔不變")
        if os.name != "nt" and dst.stat().st_mode & 0o644 != 0o644:
            fails.append("rewrite：寫出的檔案要讓其他使用者讀得到（容器外的 hashFiles）")
        bad = D / "bad.sarif"
        bad.write_text("{", encoding="utf-8")
        dst2 = D / "out/none.sarif"
        if rewrite(bad, dst2) is None or dst2.exists():
            fails.append("rewrite：無法解析 → 回報原因、不寫出 --out")
        if rewrite(D / "missing.sarif", dst2) is None or dst2.exists():
            fails.append("rewrite：檔案缺席 → 回報原因、不寫出 --out")
        with contextlib.redirect_stderr(io.StringIO()):
            same = main(["--in", str(src), "--out", str(src)])
        if same != 2:
            fails.append("main：--in 與 --out 同一個檔案 → 退出碼 2")
        if [p.name for p in (D / "out").iterdir()] != ["semgrep.sarif"]:
            fails.append("rewrite：不留暫存檔")
    return fails


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        _fails = selftest()
        for _f in _fails:
            print("FAIL", _f)
        print("selftest " + ("通過" if not _fails else f"失敗 {len(_fails)} 項"))
        sys.exit(1 if _fails else 0)
    sys.exit(main())
