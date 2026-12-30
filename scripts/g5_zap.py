#!/usr/bin/env python3
"""VibeSec G5：把 OWASP ZAP（api-scan／baseline）的 JSON 報告轉成 G5 的覆蓋與 SARIF 結果，給 staging 的 G5 api-probes 合併。

  python3 scripts/g5_zap.py --report api=reports/zap-api.json --report baseline=reports/zap-baseline.json \\
      --conf config/zap/api-scan.conf --target http://127.0.0.1:8000 --out reports/g5-zap.json
  python3 scripts/g5_zap.py selftest

判定：
  - 報告缺席或無法解析 → 該掃描 untested（incomplete ≠ pass；vibesec.yaml g5 tools 含 zap-baseline、zap-api-scan）。
  - 報告沒有任何 site（site: [] 或缺 site）→ untested（spider 沒掃到目標或 API 定義匯入失敗）；有 site 但沒有警示 → pass。
  - 只採計 origin 與授權目標（--target，已經 target_guard 檢查）相同的 site：scheme、host 不分大小寫，port 依 scheme 補預設值。
    沒有任何目標 site（掃到的是別的 origin、舊報告或設定錯誤）→ untested；別的 origin 上的警示不列為發現。
    沒給 --target → 無法確認 site 是受測目標，兩個掃描都 untested。
  - 規則在 conf 為 IGNORE／OUTOFSCOPE → 略過；conf 沒列且 riskcode 0（Informational）→ 略過；其餘列為發現。
  - 規則 ID：以 config/catalogs/cwe-map.yaml 的 implemented_by（zap:<id>）反查 vibesec 規則；查不到 → zap:<pluginid>
    （AGENTS.md 規則 3：不自行對應）。tier 一律由 scripts/vibesec_policy.py 決定（外部規則預設 advisory）。
  - 同一 pluginid 在兩個掃描都出現只記一次（來源合併）。
退出碼：0 已寫出結果；2 參數或寫檔錯誤。
"""
from __future__ import annotations
import argparse, json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from target_guard import parse_origin, same_origin  # noqa: E402
from target_profile import NotApplicable, TargetProfile, load_target_profile  # noqa: E402
SARIF_URI = ".github/workflows/staging-blackbox.yml"
SCANS = {"api": ("zap_api_scan", "zap-api-scan"), "baseline": ("zap_baseline", "zap-baseline")}
SKIP_ACTIONS = {"IGNORE", "OUTOFSCOPE"}
AUTH_CHECKS = ("session_check", "bola_idor", "jwt_alg_none")   # jwt_alg_none 對應 profile 的 jwt_paths（#354）
UNAUTH_REASON = "受測服務宣告有需認證端點，但 ZAP 未帶認證 token"


def target_requires_auth(policy_root: pathlib.Path, target: str | None) -> bool:
    """依受測服務宣告（config/target-profiles.yaml）判斷目標是否宣告了需認證端點（#354）。
    只要 session_check、bola_idor 或 jwt_paths 任一項已宣告且非 not_applicable → True；未宣告或無效宣告 → False。"""
    prof = load_target_profile(policy_root, target)
    if not isinstance(prof, TargetProfile):
        return False
    return any((d := prof.for_check(cid)) is not None and not isinstance(d, NotApplicable) for cid in AUTH_CHECKS)


def load_conf(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        parts = ln.split("\t")
        if len(parts) >= 2 and parts[0].strip().isdigit():
            out[parts[0].strip()] = parts[1].strip().upper()
    return out


def load_impl(root: pathlib.Path) -> dict[str, str]:
    import yaml
    d = yaml.safe_load((root / "config/catalogs/cwe-map.yaml").read_text(encoding="utf-8")) or {}
    impl: dict[str, str] = {}
    for rid, meta in (d.get("rules") or {}).items():
        for ref in (meta or {}).get("implemented_by") or []:
            if str(ref).startswith("zap:"):
                impl.setdefault(str(ref), rid)
    return impl


def convert(reports: dict[str, pathlib.Path | None], conf: dict[str, str], impl: dict[str, str], policy,
            target: str | None = None, *, authenticated: bool | None = None, requires_auth: bool = False) -> dict:
    coverage: dict[str, dict] = {}
    base_addr = target.strip() if isinstance(target, str) else ""
    valid_base = parse_origin(base_addr) is not None
    tools: list[dict] = []
    rules: dict[str, dict] = {}
    by_plugin: dict[str, dict] = {}
    for scan, (cov_key, tool_name) in SCANS.items():
        path = reports.get(scan)
        tool = {"name": tool_name, "version": None, "state": "ran", "exit_code": None,
                "output_ref": str(path) if path else None, "duration_seconds": None}
        try:
            data = json.loads(path.read_text(encoding="utf-8")) if path else None
            sites = data["site"]
            if isinstance(sites, dict):
                sites = [sites]
            if not isinstance(sites, list):
                raise ValueError("site")
            version = data.get("@version")
        except Exception as e:
            tool["state"] = "missing" if not path or not path.exists() else "error"
            tools.append(tool)
            coverage[cov_key] = {"state": "untested",
                                 "reason": f"ZAP {tool_name} 沒有可解析的報告（{type(e).__name__}）"}
            continue
        tool["version"] = version
        tools.append(tool)
        # 沒有任何 site：spider 什麼都沒碰到、目標不可達或匯入 OpenAPI 失敗 → 沒有實測，不是 pass
        sites = [x for x in sites if isinstance(x, dict)]
        if not sites:
            coverage[cov_key] = {"state": "untested",
                                 "reason": f"ZAP {tool_name} 報告沒有任何 site（未掃到目標：spider 無結果、目標不可達或 API 定義匯入失敗）"}
            continue
        if not valid_base:
            coverage[cov_key] = {"state": "untested",
                                 "reason": f"ZAP {tool_name}：沒有可解析的授權目標（--target {target!r}），無法確認報告的 site 是受測目標"}
            continue
        seen = [str(x.get("@name")) for x in sites]
        sites = [
            x for x in sites
            if isinstance(x.get("@name"), str) and same_origin(x["@name"].strip(), base_addr)[0]
        ]
        if not sites:
            coverage[cov_key] = {"state": "untested",
                                 "reason": f"ZAP {tool_name} 報告沒有授權目標 {target} 的 site（實際為 {', '.join(seen[:5])}）"}
            continue
        hits = 0
        for site in sites:
            for a in site.get("alerts") or []:
                if not isinstance(a, dict):
                    continue
                pid = str(a.get("pluginid") or "").strip()
                if not pid:
                    continue
                action = conf.get(pid)
                if action in SKIP_ACTIONS:
                    continue
                try:
                    risk = int(a.get("riskcode") or 0)
                except (TypeError, ValueError):
                    risk = 0
                if action is None and risk == 0:
                    continue
                hits += 1
                inst = a.get("instances") if isinstance(a.get("instances"), list) else []
                uris = [i.get("uri") for i in inst if isinstance(i, dict) and i.get("uri")]
                cur = by_plugin.setdefault(pid, {"alert": a.get("alert") or a.get("name") or pid,
                                                 "cweid": a.get("cweid"), "risk": risk, "count": 0,
                                                 "uris": [], "sources": [], "action": action or "WARN"})
                try:
                    n = int(a.get("count") or 0)
                except (TypeError, ValueError):   # count 非數字：不得讓整份報告崩潰，改以 instances 數計
                    n = 0
                cur["count"] += n if n > 0 else (len(inst) or 1)
                cur["uris"] += [u for u in uris if u not in cur["uris"]][:3]
                if tool_name not in cur["sources"]:
                    cur["sources"].append(tool_name)
        if hits:
            coverage[cov_key] = {"state": "fail", "reason": None}
        elif requires_auth and authenticated is not True:
            coverage[cov_key] = {"state": "untested", "reason": UNAUTH_REASON}
        else:
            coverage[cov_key] = {"state": "pass", "reason": None}
    results: list[dict] = []
    for pid, f in sorted(by_plugin.items()):
        rule_id = impl.get(f"zap:{pid}", f"zap:{pid}")
        tier = policy.tier(rule_id)
        rules.setdefault(rule_id, {"id": rule_id, "name": rule_id, "shortDescription": {"text": f["alert"]},
                                   "defaultConfiguration": {"level": "error" if tier == "blocking" else "warning"},
                                   "properties": {"policy_tier": tier}})
        where = f"，例：{f['uris'][0]}" if f["uris"] else ""
        results.append({"ruleId": rule_id, "level": "error" if tier == "blocking" else "warning",
                        "message": {"text": f"ZAP {pid} {f['alert']}（{f['count']} 處{where}；conf {f['action']}）"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": SARIF_URI}}}],
                        "properties": {"policy_tier": tier, "source": "+".join(f["sources"]), "zap_pluginid": pid,
                                       "cweid": f["cweid"], "zap_riskcode": f["risk"]}})
    return {"coverage": coverage, "tools": tools, "rules": rules, "results": results}


def unreadable(problem: str, reports: dict[str, pathlib.Path | None]) -> dict:
    """政策檔讀不到：沒有執行轉換、沒有分類任何結果；每個掃描 untested 並寫明未完成原因（incomplete ≠ pass）。
    tool 照實記錄 ZAP 是否留下報告（ZAP 本身有沒有跑與政策無關）。"""
    tools = []
    for scan, (_, tool_name) in SCANS.items():
        path = reports.get(scan)
        tools.append({"name": tool_name, "version": None, "state": "ran" if path and path.is_file() else "missing",
                      "exit_code": None, "output_ref": str(path) if path else None, "duration_seconds": None})
    return {"coverage": {cov_key: {"state": "untested", "reason": problem} for cov_key, _ in SCANS.values()},
            "tools": tools, "rules": {}, "results": []}


def selftest() -> list[str]:
    import tempfile
    from vibesec_policy import Policy
    fails: list[str] = []
    conf = {"10038": "WARN", "40018": "FAIL", "10096": "IGNORE", "40040": "FAIL"}
    impl = {"zap:10038": "vibesec.g3.missing-csp", "zap:40040": "vibesec.g5.cors-reflect-origin"}
    pol = Policy(ROOT)
    T = "http://127.0.0.1:8000"   # 授權目標（staging 的 steps.target.outputs.url）
    rep_api = {"@version": "2.16.1", "site": [{"@name": "http://127.0.0.1:8000", "alerts": [
        {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3", "cweid": "89", "count": "1",
         "instances": [{"uri": "http://127.0.0.1:8000/users?id=1"}]},
        {"pluginid": "10096", "alert": "Timestamp Disclosure", "riskcode": "1"},
        {"pluginid": "10027", "alert": "Suspicious Comments", "riskcode": "0"},
        {"pluginid": "40040", "alert": "CORS Header", "riskcode": "2", "instances": [{"uri": "http://127.0.0.1:8000/"}]}]}]}
    rep_base = {"@version": "2.16.1", "site": {"@name": "http://127.0.0.1:8000", "alerts": [
        {"pluginid": "10038", "alert": "CSP Header Not Set", "riskcode": "2", "count": "4"},
        {"pluginid": "40040", "alert": "CORS Header", "riskcode": "2"}]}}
    with tempfile.TemporaryDirectory() as d:
        dp = pathlib.Path(d)
        (dp / "api.json").write_text(json.dumps(rep_api), encoding="utf-8")
        (dp / "base.json").write_text(json.dumps(rep_base), encoding="utf-8")
        (dp / "bad.json").write_text("{not json", encoding="utf-8")
        r = convert({"api": dp / "api.json", "baseline": dp / "base.json"}, conf, impl, pol, target=T)
        ids = sorted(x["ruleId"] for x in r["results"])
        if ids != ["vibesec.g3.missing-csp", "vibesec.g5.cors-reflect-origin", "zap:40018"]:
            fails.append(f"規則對應／過濾錯誤：{ids}")
        cors = [x for x in r["results"] if x["ruleId"] == "vibesec.g5.cors-reflect-origin"]
        if len(cors) != 1 or cors[0]["properties"]["source"] != "zap-api-scan+zap-baseline":
            fails.append(f"同一 pluginid 應合併來源：{cors}")
        for x in r["results"]:
            if x["properties"]["policy_tier"] != pol.tier(x["ruleId"]):
                fails.append(f"tier 必須來自政策：{x['ruleId']}")
        if r["coverage"]["zap_api_scan"]["state"] != "fail" or r["coverage"]["zap_baseline"]["state"] != "fail":
            fails.append(f"有發現的掃描應記 fail：{r['coverage']}")
        r = convert({"api": dp / "missing.json", "baseline": dp / "bad.json"}, conf, impl, pol, target=T)
        if [r["coverage"][k]["state"] for k in ("zap_api_scan", "zap_baseline")] != ["untested", "untested"]:
            fails.append(f"缺席／壞掉的報告應 untested：{r['coverage']}")
        if [t["state"] for t in r["tools"]] != ["missing", "error"]:
            fails.append(f"工具狀態應為 missing／error：{r['tools']}")
        r = convert({"api": None, "baseline": None}, conf, impl, pol, target=T)
        if any(v["state"] != "untested" for v in r["coverage"].values()):
            fails.append("未提供報告應 untested")
        (dp / "clean.json").write_text(json.dumps({"site": [{"@name": T, "alerts": [
            {"pluginid": "10096", "riskcode": "1"}, {"pluginid": "10027", "riskcode": "0"}]}]}), encoding="utf-8")
        r = convert({"api": dp / "clean.json", "baseline": dp / "clean.json"}, conf, impl, pol, target=T)
        if any(v["state"] != "pass" for v in r["coverage"].values()) or r["results"]:
            fails.append(f"只有略過的警示 → pass 且無發現：{r['coverage']} {r['results']}")
        for name, rep in (("empty", {"@version": "2.16.1", "site": []}), ("nosite", {"@version": "2.16.1"}),
                          ("junk", {"site": ["x", None]})):
            (dp / f"{name}.json").write_text(json.dumps(rep), encoding="utf-8")
            r = convert({"api": dp / f"{name}.json", "baseline": dp / f"{name}.json"}, conf, impl, pol)
            if any(v["state"] != "untested" for v in r["coverage"].values()):
                fails.append(f"報告 {name}（沒有 site）應 untested：{r['coverage']}")
        (dp / "nosalerts.json").write_text(json.dumps({"site": [{"@name": "http://127.0.0.1:8000", "alerts": []}]}), encoding="utf-8")
        r = convert({"api": dp / "nosalerts.json", "baseline": dp / "nosalerts.json"}, conf, impl, pol, target=T)
        if any(v["state"] != "pass" for v in r["coverage"].values()):
            fails.append(f"有 site、零警示 → pass：{r['coverage']}")
        (dp / "badcount.json").write_text(json.dumps({"site": [{"@name": T, "alerts": [
            {"pluginid": "40018", "riskcode": "3", "count": "n/a", "instances": [{"uri": "u1"}, {"uri": "u2"}]},
            {"pluginid": "10038", "riskcode": None, "count": None}]}]}), encoding="utf-8")
        try:
            r = convert({"api": dp / "badcount.json", "baseline": None}, conf, impl, pol, target=T)
            got = {x["properties"]["zap_pluginid"]: x["message"]["text"] for x in r["results"]}
            if "2 處" not in got.get("40018", "") or r["coverage"]["zap_api_scan"]["state"] != "fail":
                fails.append(f"count 非數字 → 改以 instances 數計：{got}")
        except Exception as e:
            fails.append(f"count／riskcode 非數字不得崩潰：{type(e).__name__}: {e}")
        # site 必須是授權目標：報告掃到的是別的 origin（重新導向、舊報告、設定錯誤）時，授權目標其實沒有實測，
        # 不得記 pass；別的 origin 上的警示也不屬於這次受測目標，不列為發現
        sqli = {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3"}
        for label, names, want, want_hits in [
            ("只有別的主機", ["http://evil.example"], "untested", 0),
            ("同主機不同 port", ["http://127.0.0.1:9000"], "untested", 0),
            ("同主機不同 scheme", ["https://127.0.0.1:8000"], "untested", 0),
            ("目標＋外部資源：只採計目標", [T, "https://cdn.example"], "fail", 1),
            ("大小寫與結尾斜線視為同一 origin", ["HTTP://127.0.0.1:8000/"], "fail", 1),
        ]:
            sites = [{"@name": n, "alerts": [sqli] if n.lower().rstrip("/") == T or n == names[-1] else []} for n in names]
            (dp / "site.json").write_text(json.dumps({"site": sites}), encoding="utf-8")
            try:
                r = convert({"api": dp / "site.json", "baseline": None}, conf, impl, pol, target=T)
            except Exception as e:
                fails.append(f"site 比對（{label}）：{type(e).__name__}: {e}"); continue
            cov = r["coverage"]["zap_api_scan"]
            if cov["state"] != want or len(r["results"]) != want_hits \
                    or (want == "untested" and names[0] not in (cov.get("reason") or "")):
                fails.append(f"site 比對（{label}）→ {want}、發現 {want_hits} 項，untested 時理由列出實際的 site"
                             f"（得到 {cov}，發現 {len(r['results'])} 項）")
        try:
            r = convert({"api": dp / "site.json", "baseline": None}, conf, impl, pol, target="https://staging.example")
            if r["coverage"]["zap_api_scan"]["state"] != "untested":
                fails.append(f"預設 port：https://staging.example 不等於 http://127.0.0.1:8000（得到 {r['coverage']}）")
            (dp / "port.json").write_text(json.dumps({"site": [{"@name": "https://staging.example:443", "alerts": []}]}), encoding="utf-8")
            r = convert({"api": dp / "port.json", "baseline": None}, conf, impl, pol, target="https://staging.example")
            if r["coverage"]["zap_api_scan"]["state"] != "pass":
                fails.append(f"預設 port：https://staging.example:443 與 https://staging.example 是同一 origin（得到 {r['coverage']}）")
        except Exception as e:
            fails.append(f"site 比對（預設 port）：{type(e).__name__}: {e}")
        # CLI：沒有給 --target 就無法確認 site 是授權目標 → 兩個掃描都 untested（不是 pass）
        import contextlib, io
        out = dp / "cli.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                rc = main(["--report", f"api={dp / 'nosalerts.json'}", "--report", f"baseline={dp / 'nosalerts.json'}",
                           "--conf", str(ROOT / "config/zap/api-scan.conf"), "--out", str(out)])
            except SystemExit as e:
                rc = e.code
        cov = json.loads(out.read_text(encoding="utf-8"))["coverage"] if out.exists() else {}
        if rc != 0 or [cov.get(k, {}).get("state") for k in ("zap_api_scan", "zap_baseline")] != ["untested", "untested"]:
            fails.append(f"CLI 缺 --target → 兩個掃描都 untested 並寫出結果（exit {rc}，{cov}）")
    try:
        real = load_impl(ROOT)
        if real.get("zap:10038") != "vibesec.g3.missing-csp":
            fails.append(f"cwe-map 反查 zap:10038 應為 vibesec.g3.missing-csp，實際 {real.get('zap:10038')}")
        rc = load_conf(ROOT / "config/zap/api-scan.conf")
        if rc.get("10038") != "WARN" or rc.get("10096") != "IGNORE":
            fails.append("config/zap/api-scan.conf 解析結果不符預期")
    except Exception as e:
        fails.append(f"讀取 repo 設定失敗：{type(e).__name__}: {e}")
    # 政策檔讀不到 → 進入點就停：每個掃描 untested 並寫明未完成原因、tool error、沒有任何結果（不再以例外結束）
    import contextlib, io
    from vibesec_policy import POLICY_UNREADABLE, broken_policy_root
    # tool 照實記錄 ZAP 是否有報告（ZAP 本身有沒有跑與政策無關），只有 coverage 記 untested
    with broken_policy_root() as pr, tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
        out, api = pathlib.Path(d, "g5-zap.json"), pathlib.Path(d, "api.json")
        api.write_text(json.dumps(rep_api), encoding="utf-8")
        rc = main(["--report", f"api={api}", "--conf", str(pathlib.Path(d, "none.conf")), "--target", T, "--out", str(out)],
                  policy_root=pr)
        r = json.loads(out.read_text(encoding="utf-8"))
    states = {k: (v["state"], (v["reason"] or "").startswith(POLICY_UNREADABLE + "（")) for k, v in r["coverage"].items()}
    tools = {t["name"]: t["state"] for t in r["tools"]}
    if rc != 0 or states != {k: ("untested", True) for k, _ in SCANS.values()} or r["results"] or r["rules"] \
            or tools != {"zap-api-scan": "ran", "zap-baseline": "missing"}:
        fails.append(f"政策檔讀不到 → 每個掃描 untested 並寫明原因、tool 照實記錄、沒有結果（得到 {rc}、{r}）")
    return fails


def main(argv: list[str] | None = None, policy_root: pathlib.Path = ROOT) -> int:
    """policy_root：阻擋政策所在的 repo（selftest 指向壞政策檔）。"""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", action="append", default=[], help="api=<path> 或 baseline=<path>")
    ap.add_argument("--conf", required=True)
    ap.add_argument("--target", help="授權目標 URL（已經 target_guard 檢查）；只採計 origin 相同的 site，沒給 → untested")
    auth_grp = ap.add_mutually_exclusive_group()
    auth_grp.add_argument("--authenticated", dest="authenticated", action="store_true", default=None,
                          help="ZAP 執行時已透過 replacer 帶上認證 token（#354）")
    auth_grp.add_argument("--unauthenticated", dest="authenticated", action="store_false",
                          help="ZAP 執行時未帶認證 token；目標宣告有需認證端點且零警示時記 untested（#354）")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    reports: dict[str, pathlib.Path | None] = {k: None for k in SCANS}
    for spec in a.report:
        k, _, v = spec.partition("=")
        if k not in SCANS or not v:
            print(f"--report 格式錯誤：{spec!r}（應為 api=<path> 或 baseline=<path>）", file=sys.stderr)
            return 2
        reports[k] = pathlib.Path(v)
    from vibesec_policy import load_policy
    policy, problem = load_policy(policy_root)   # 進入點只建立一次；讀不到 → 每個掃描 untested，不分類任何結果
    if problem:
        print(f"{problem}（ZAP 掃描記 untested）", file=sys.stderr)
        r = unreadable(problem, reports)
    else:
        try:
            conf = load_conf(pathlib.Path(a.conf))
        except OSError as e:
            print(f"無法讀取 {a.conf}：{e}（ZAP 掃描記 untested）", file=sys.stderr)
            conf = None
        if conf is None:
            r = convert({k: None for k in SCANS}, {}, {}, policy, target=a.target)
        else:
            req_auth = target_requires_auth(policy_root, a.target)
            r = convert(reports, conf, load_impl(ROOT), policy, target=a.target,
                        authenticated=a.authenticated, requires_auth=req_auth)
    try:
        out = pathlib.Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as e:
        print(f"無法寫出 {a.out}：{e}", file=sys.stderr)
        return 2
    print("G5 ZAP：" + "、".join(f"{k}={v['state']}" for k, v in r["coverage"].items())
          + f"；發現 {len(r['results'])} 項")
    return 0


if __name__ == "__main__":
    sys.exit(main())
