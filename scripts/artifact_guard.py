#!/usr/bin/env python3
"""VibeSec artifact 檢查：同一個 workflow run 裡同名的 artifact 不只一份時（重跑過單一 job），不採用任何一份（#478）；
指定了預期的 digest 時，只採用 digest 相符的那一份（#579）。

重跑單一 job 時，新的嘗試會再上傳一份同名的 artifact，上一次嘗試的那份仍然保留。actions/download-artifact 遇到同名多份
時取 artifact ID 最大的那份，但 ID 不保證隨時間遞增，可能讀到舊的結果（舊的 pass 就是 fail-open）。所以下載前先列出
本 run 的 artifact，每個名稱：
  剛好一份 → 輸出它的 ID，下載步驟以 artifact-ids 指定（不靠名稱挑選）；
  零份     → ID 留空、不附原因（維持現行行為：缺席 → incomplete）；
  不只一份 → ID 留空，附原因（同名多份）；
  列不出   → 每個名稱的 ID 都留空，附原因（無法判定；不退回照名稱下載）。

名稱相同不代表是預期的 job 上傳的（#579）：同一個 run 裡執行 PR 程式的 job（pr-gates 的 repo-validate）可以搶先上傳同名的
artifact。所以上傳的 job 以 outputs 傳出 upload-artifact 的 artifact-digest（SHA-256），下載的 job 以 --expect-digest 交給
plan，和 API 列出的 digest 比對。有 --expect-digest 的名稱：
  剛好一份、digest 相符          → 輸出 ID；
  剛好一份、digest 不符          → ID 留空，附原因（不是該 job 上傳的那一份）；
  剛好一份、預期值是空字串        → ID 留空，附原因（該 job 沒有傳出 digest：上傳步驟沒有成功，這一份不是它上傳的）；
  剛好一份、API 沒有列出 digest   → ID 留空，附原因（無法核對）；
  預期值不是 SHA-256             → ID 留空，附原因；
  零份、預期值非空               → ID 留空，附原因（job 說上傳了卻列不到）；
  零份、預期值是空字串            → 同上面的「零份」（缺席 → incomplete）。
有原因的名稱由 apply 把依賴它的閘門記 incomplete。
其中「剛好一份、digest 不符／預期值是空字串／API 沒有列出 digest」只有同名 artifact 被搶先上傳才會出現（#598）：plan 在該名稱
標 tamper: true，apply 在原因前加 gate_verdict.TAMPER_MARK，gate_verdict 在 enforce 下不看政策清單、一律記 exit 2
（shadow 的實際退出碼不變）。同名多份、零份、預期值格式不對、列不出不標 tamper，照政策清單處理。

用法（CI 以 python3 -I 執行受信任的副本）：
  python3 -I scripts/artifact_guard.py plan --repo <owner/repo> --run-id <id> --name <artifact> [--name …] \\
      [--expect-digest <artifact>=<sha256 hex，可帶 sha256: 前綴；空字串 = job 沒有傳出>] … \\
      --out plan.json [--github-output "$GITHUB_OUTPUT"]
      環境變數：GITHUB_TOKEN（必要，需要 actions: read）、GITHUB_API_URL（預設 https://api.github.com）。
      GITHUB_OUTPUT 寫 id_<名稱的 - 與 . 換成 _>=<ID 或空字串>。下載步驟必須以 if 擋住空字串：
      download-artifact 的 artifact-ids 是空字串時會退回「下載全部」。
  python3 -I scripts/artifact_guard.py apply --plan plan.json --gate G<N>=<artifact>[,<artifact>…] … \\
      --reports-dir reports --commit <sha> [--full-scope G<N> …]
      依賴的 artifact 有原因（同名多份、digest 不符、列不出）或 plan 讀不到的閘門：把 <reports-dir>/g<N>-gate.json 改寫成
      incomplete，原因寫明（controls 不使用舊內容；mode、tier 取自受信任的政策；scope 預設 diff，--full-scope 的閘門為 full）。
      沒有受影響的閘門不動。plan 裡某個名稱是零份（缺席）時不改寫：照現行行為由後續步驟記 incomplete。
  python3 scripts/artifact_guard.py selftest
退出碼：0 已寫出結果（即使有名稱或閘門被擋下）；2 參數不合法（含兩個名稱對到同一個輸出名稱、--expect-digest 的名稱不在 --name 裡或重複）、寫檔失敗、受信任的政策
讀不到（apply）；selftest 失敗是 1。
token 不寫進任何輸出（AGENTS.md 規則 7）。
"""
from __future__ import annotations
import argparse, http.client, json, pathlib, re, sys, time, urllib.error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # python3 -I 時腳本目錄不在 sys.path
import https_only  # noqa: E402  只走 HTTPS、驗證憑證、不跟隨轉址；5xx 重試
from gate_verdict import TAMPER_MARK  # noqa: E402  搶先上傳的標記只有一份（gate_verdict 依它判定，#598）

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL_NAME, VERSION = "vibesec-artifact-guard", "1.0.0"
USER_AGENT = f"{TOOL_NAME}/{VERSION}"
PER_PAGE = 100
MAX_PAGES = 50                       # 5000 份：超過就當成無法判定，不無限翻頁
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
GATE_SPEC = re.compile(r"^(G[0-6])=([A-Za-z0-9_.,-]+)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
EXPECT_SPEC = re.compile(r"^([A-Za-z0-9_.-]+)=(.*)$", re.S)
RERUN_HINT = "請重跑整個 workflow（PR 請 close／reopen 或推新 commit），不要只重跑單一 job"


class UsageError(Exception):
    pass


class ListProblem(Exception):
    """列不出本 run 的 artifact：每個名稱都無法判定。訊息不含 token。"""


def output_key(name: str) -> str:
    return "id_" + re.sub(r"[-.]", "_", name)


def dup_reason(name: str, count: int) -> str:
    return f"同名 artifact {name} 有 {count} 份（來自不同的嘗試）；{RERUN_HINT}"


def list_reason(problem: str) -> str:
    return f"無法列出本 run 的 artifact（{problem}），無法判定是否有同名多份；不採用任何一份"


def norm_digest(value) -> str | None:
    """SHA-256 digest → 64 碼小寫 hex（接受 sha256: 前綴與大寫）；不是字串或格式不對 → None。"""
    m = DIGEST_RE.match(value.strip().lower()) if isinstance(value, str) else None
    return m.group(1) if m else None


def digest_reason(name: str, count: int, listed, expected: str) -> str | None:
    """純函式：有 --expect-digest 的名稱，這一份能不能採用 → None（可以，或零份且預期值為空：照缺席處理）或原因。
    count 只會是 0 或 1（同名多份已先擋下）。原因不含完整 digest 以外的內容；digest 不是祕密。"""
    want = norm_digest(expected)
    if expected.strip() and want is None:
        return f"{name} 的預期 digest 格式不對（不是 SHA-256），無法核對；不採用"
    if count == 0:
        return None if want is None else f"上傳 {name} 的 job 傳出了 digest，本 run 卻列不到這個 artifact；無法採用"
    if want is None:
        return (f"上傳 {name} 的 job 沒有傳出 artifact 的 digest（上傳步驟沒有成功），本 run 卻有同名的 artifact："
                f"不是該 job 上傳的那一份，不採用")
    have = norm_digest(listed)
    if have is None:
        return f"API 沒有列出 {name} 的 digest（或格式不對），無法核對是不是該 job 上傳的那一份；不採用"
    if have != want:
        return (f"{name} 的 digest 不符（job 傳出 sha256:{want[:12]}…，本 run 列出的是 sha256:{have[:12]}…）："
                f"不是該 job 上傳的那一份，不採用")
    return None


def is_tamper(count: int, expected: str) -> bool:
    """純函式：digest_reason 有原因時，是不是搶先上傳的訊號（#598）。剛好一份、預期值是空字串或合法的 SHA-256
    → 是（digest 不符、job 沒傳出 digest 卻有同名、API 沒列出 digest）；零份（缺席）、預期值格式不對 → 不是。"""
    return count == 1 and (not expected.strip() or norm_digest(expected) is not None)


def make_transport(env: dict):
    """生產轉接器：Authorization 取自 GITHUB_TOKEN。沒有 token → None（呼叫端記為無法判定）。"""
    bearer = (env or {}).get("GITHUB_TOKEN")
    if not bearer:
        return None
    return https_only.UrllibHttpsOnly(user_agent=USER_AGENT, headers={
        "Authorization": f"Bearer {bearer}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})


def list_artifacts(api: str, repo: str, run_id: str, *, transport, sleep) -> list[dict]:
    """本 run 的全部 artifact（含 expired）。回應形狀不對、份數比 total_count 少 → ListProblem。"""
    out, total = [], None
    for page in range(1, MAX_PAGES + 1):
        url = f"{api}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page={PER_PAGE}&page={page}"
        try:
            doc = https_only.get_json(url, timeout=20, retries=3, backoff=3, transport=transport, sleep=sleep)
        except urllib.error.HTTPError as e:
            raise ListProblem(f"HTTP {e.code}") from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
            raise ListProblem(f"{type(e).__name__}") from None
        items = doc.get("artifacts") if isinstance(doc, dict) else None
        count = doc.get("total_count") if isinstance(doc, dict) else None
        if not isinstance(items, list) or not isinstance(count, int) or isinstance(count, bool):
            raise ListProblem("回應的形狀不對（artifacts／total_count）")
        for item in items:
            if not (isinstance(item, dict) and isinstance(item.get("id"), int) and not isinstance(item.get("id"), bool)
                    and isinstance(item.get("name"), str)):
                raise ListProblem("回應的形狀不對（artifact 缺 id 或 name）")
            out.append(item)
        total = count
        if len(out) >= total or not items:
            break
    else:
        raise ListProblem(f"超過 {MAX_PAGES} 頁")
    if len(out) < total:
        raise ListProblem(f"只取得 {len(out)} 份，少於 total_count {total}")
    return out


def decide(names, artifacts: list[dict] | None, problem: str | None, expected: dict[str, str] | None = None) -> dict:
    """純函式：每個名稱的 {id, count, reason}。artifacts 為 None（列不出）→ 全部無法判定。
    expected（#579）：{名稱: 預期的 digest 或空字串}；列在裡面的名稱另外核對 digest（digest_reason），不符就不給 ID。"""
    plan = {}
    for name in names:
        if artifacts is None:
            plan[name] = {"id": None, "count": None, "reason": list_reason(problem)}
            continue
        same = sorted((a for a in artifacts if a["name"] == name), key=lambda a: a["id"])
        if len(same) > 1:
            plan[name] = {"id": None, "count": len(same), "reason": dup_reason(name, len(same))}
            continue
        entry = {"id": same[0]["id"] if same else None, "count": len(same), "reason": None}
        if expected is not None and name in expected:
            why = digest_reason(name, len(same), same[0].get("digest") if same else None, expected[name])
            if why:
                entry.update(id=None, reason=why)
                if is_tamper(len(same), expected[name]):
                    entry["tamper"] = True
        plan[name] = entry
    return plan


def _parse(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False, exit_on_error=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    plan_ap = sub.add_parser("plan", allow_abbrev=False, exit_on_error=False)
    plan_ap.add_argument("--repo", required=True)
    plan_ap.add_argument("--run-id", required=True)
    plan_ap.add_argument("--name", action="append", required=True)
    plan_ap.add_argument("--expect-digest", action="append", default=[])
    plan_ap.add_argument("--out", required=True)
    plan_ap.add_argument("--github-output")
    apply_ap = sub.add_parser("apply", allow_abbrev=False, exit_on_error=False)
    apply_ap.add_argument("--plan", required=True)
    apply_ap.add_argument("--gate", action="append", required=True)
    apply_ap.add_argument("--reports-dir", required=True)
    apply_ap.add_argument("--commit", required=True)
    apply_ap.add_argument("--full-scope", action="append", default=[])
    try:
        args = ap.parse_args(argv)
    except (argparse.ArgumentError, SystemExit) as e:
        raise UsageError(str(e)) from None
    if args.cmd == "plan":
        if not REPO_RE.match(args.repo):
            raise UsageError(f"--repo 不合法：{args.repo!r}")
        if not args.run_id.isdigit():
            raise UsageError(f"--run-id 不合法：{args.run_id!r}")
        for n in args.name:
            if not NAME_RE.match(n):
                raise UsageError(f"--name 不合法：{n!r}")
        if len(set(args.name)) != len(args.name):
            raise UsageError("--name 重複")
        if len({output_key(n) for n in args.name}) != len(args.name):   # args-b 與 args.b 都是 id_a_b：GITHUB_OUTPUT 會互相覆蓋
            raise UsageError(f"--name 對到相同的輸出名稱：{args.name}")
        args.expected = {}
        for spec in args.expect_digest:
            m = EXPECT_SPEC.match(spec)
            if not m or m.group(1) not in args.name:
                raise UsageError(f"--expect-digest 不合法（<--name 列出的 artifact>=<digest>）：{spec[:80]!r}")
            if m.group(1) in args.expected:
                raise UsageError(f"--expect-digest {m.group(1)} 重複")
            args.expected[m.group(1)] = m.group(2)
    else:
        args.gates = {}
        for spec in args.gate:
            m = GATE_SPEC.match(spec)
            names = m.group(2).split(",") if m else []
            if not m or not all(NAME_RE.match(n) for n in names):
                raise UsageError(f"--gate 不合法：{spec!r}（G<N>=<artifact>[,<artifact>…]）")
            if m.group(1) in args.gates:
                raise UsageError(f"--gate {m.group(1)} 重複")
            args.gates[m.group(1)] = names
        if not SHA_RE.match(args.commit):
            raise UsageError(f"--commit 不是 40 碼 SHA：{args.commit!r}")
        if any(g not in args.gates for g in args.full_scope):
            raise UsageError(f"--full-scope 的閘門沒有對應的 --gate：{args.full_scope}")
    return args


def _write_all(write) -> bool:
    """寫檔失敗（OSError）→ stderr 寫明、回傳 False（呼叫端退出碼 2）。plan 與 apply 共用。"""
    try:
        write()
        return True
    except OSError as e:
        print(f"artifact_guard：寫檔失敗（{type(e).__name__}：{e}）", file=sys.stderr)
        return False


def plan_cmd(args, *, env, transport, sleep) -> int:
    api = (env.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    artifacts, problem = None, None
    if not api.startswith("https://"):
        problem = "GITHUB_API_URL 不是 https"
    else:
        transport = transport if (transport is not None and env.get("GITHUB_TOKEN")) else make_transport(env)
        if transport is None:
            problem = "缺 GITHUB_TOKEN"
        else:
            try:
                artifacts = list_artifacts(api, args.repo, args.run_id, transport=transport, sleep=sleep)
            except ListProblem as e:
                problem = str(e)
    plan = decide(args.name, artifacts, problem, args.expected or None)
    doc = {"run_id": int(args.run_id), "list_problem": problem, "artifacts": plan}
    def write():
        pathlib.Path(args.out).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if args.github_output:
            with open(args.github_output, "a", encoding="utf-8") as fh:
                for name in args.name:
                    entry = plan[name]
                    fh.write(f"{output_key(name)}={entry['id'] if entry['id'] is not None else ''}\n")
    if not _write_all(write):
        return 2
    for name in args.name:
        entry = plan[name]
        if entry["reason"]:
            print(f"::error::{entry['reason']}")
        elif entry["id"] is None:
            print(f"{name}：本 run 沒有這個 artifact（缺席，依賴它的步驟照現行行為記 incomplete）")
        else:
            print(f"{name}：ID {entry['id']}（剛好一份" + ("，digest 相符）" if name in args.expected else "）"))
    return 0


def read_plan(path: str) -> tuple[dict | None, str | None]:
    """plan.json → (artifacts, None)；讀不到、無法解析、形狀不對 → (None, 原因)。"""
    try:
        doc = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, f"{path} 不存在"
    except (OSError, ValueError) as e:
        return None, f"{path} 無法解析（{type(e).__name__}）"
    arts = doc.get("artifacts") if isinstance(doc, dict) else None
    if not isinstance(arts, dict) or not all(
            isinstance(v, dict) and (v.get("reason") is None or isinstance(v.get("reason"), str))
            and isinstance(v.get("tamper", False), bool) for v in arts.values()):
        return None, f"{path} 的形狀不對"
    return arts, None


def gate_problems(gates: dict, arts: dict | None, problem: str | None) -> dict[str, list[str]]:
    """純函式：{閘門: [原因…]}，只列受影響的閘門。plan 讀不到 → 每個閘門都受影響；名稱不在 plan 裡也算。"""
    out = {}
    for g, names in gates.items():
        if arts is None:
            out[g] = [f"artifact 檢查結果讀不到（{problem}），無法判定 {'、'.join(names)} 是否同名多份"]
            continue
        why = []
        for n in names:
            if n not in arts:
                why.append(f"artifact 檢查沒有涵蓋 {n}，無法判定是否同名多份")
            elif arts[n].get("reason"):
                r = (TAMPER_MARK + arts[n]["reason"]) if arts[n].get("tamper") is True else arts[n]["reason"]
                if r not in why:   # 同一個原因（例如列不出）只寫一次
                    why.append(r)
        if why:
            out[g] = why
    return out


def apply_cmd(args, *, policy_root: pathlib.Path) -> int:
    import gate_result
    from vibesec_policy import load_policy
    policy, problem = load_policy(policy_root)
    if problem:
        print(f"artifact_guard：受信任的政策讀不到（{problem}）", file=sys.stderr)
        return 2
    arts, plan_problem = read_plan(args.plan)
    affected = gate_problems(args.gates, arts, plan_problem)
    docs = {}
    for g, why in sorted(affected.items()):
        run = gate_result.GateRun(g, controls=[], mode=policy.mode, scope="full" if g in args.full_scope else "diff",
                                  commit=args.commit, risk_tier=policy.risk_tier)
        docs[g] = run.unreadable("；".join(why), tool_name=TOOL_NAME, version=VERSION)
    def write():
        d = pathlib.Path(args.reports_dir)
        d.mkdir(parents=True, exist_ok=True)
        for g, doc in docs.items():
            (d / f"{g.lower()}-gate.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not _write_all(write):
        return 2
    for g, why in sorted(affected.items()):
        print(f"::error::{g} 記為 incomplete：{'；'.join(why)}")
    if not affected:
        print("artifact_guard：沒有受影響的閘門")
    return 0


def main(argv=None, *, env=None, transport=None, sleep=time.sleep, policy_root: pathlib.Path = ROOT) -> int:
    import os
    argv = sys.argv[1:] if argv is None else argv
    env = dict(os.environ) if env is None else env
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    try:
        args = _parse(argv)
    except UsageError as e:
        print(f"artifact_guard：{e}", file=sys.stderr)
        return 2
    if args.cmd == "apply":
        return apply_cmd(args, policy_root=policy_root)
    return plan_cmd(args, env=env, transport=transport, sleep=sleep)


def selftest() -> list[str]:
    """plan：同名兩份（ID 較大者較舊）不採用、剛好一份給 ID、列不出（403）全部無法判定、token 不進輸出；
    apply：受影響的閘門改寫成 incomplete、其他閘門不動。完整的行為測試在 tests/test_artifact_guard.py。"""
    import contextlib, io, tempfile
    from vibesec_policy import temp_policy_root
    fails, sentinel = [], "sentinel-value-for-selftest-only-0001"
    env = {"GITHUB_TOKEN": sentinel, "GITHUB_API_URL": "https://api.example.invalid"}

    class Fake:
        def __init__(self, body):
            self.body = body

        def get(self, url, timeout):
            if isinstance(self.body, Exception):
                raise self.body
            return json.dumps(self.body).encode()

    arts = {"total_count": 3, "artifacts": [{"id": 900, "name": "a"}, {"id": 870, "name": "b"}, {"id": 910, "name": "b"}]}
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out, \
            contextlib.redirect_stderr(io.StringIO()):
        t = pathlib.Path(d)
        for label, body, want in (
                ("同名兩份", arts, {"a": 900, "b": None}),
                ("403", urllib.error.HTTPError("https://x.invalid", 403, "forbidden", {}, None), {"a": None, "b": None})):
            gh = t / f"{label}.out"
            rc = main(["plan", "--repo", "o/r", "--run-id", "1", "--name", "a", "--name", "b", "--out", str(t / "p.json"),
                       "--github-output", str(gh)], env=env, transport=Fake(body), sleep=lambda s: None)
            plan = json.loads((t / "p.json").read_text(encoding="utf-8")) if rc == 0 else {}
            got = {n: e["id"] for n, e in (plan.get("artifacts") or {}).items()}
            if rc != 0 or got != want:
                fails.append(f"plan（{label}）：預期 0 與 {want}，得到 {rc} 與 {got}")
            if label == "同名兩份" and "有 2 份" not in ((plan.get("artifacts") or {}).get("b") or {}).get("reason", ""):
                fails.append("plan（同名兩份）：原因沒有寫明份數")
            if label == "403" and not all(e.get("reason") for e in (plan.get("artifacts") or {}).values()):
                fails.append("plan（403）：每個名稱都要附無法判定的原因")
            written = (t / "p.json").read_text(encoding="utf-8") + (gh.read_text(encoding="utf-8") if gh.exists() else "")
            if sentinel in written or sentinel in out.getvalue():
                fails.append(f"plan（{label}）：token 出現在輸出裡")
        # digest（#579）：a 相符 → 給 ID；b 不符 → 不給 ID 並寫明；c 有 artifact 但 job 沒有傳出 digest → 不給 ID
        d1, d2 = "1" * 64, "2" * 64
        listed = {"total_count": 3, "artifacts": [{"id": 1, "name": "a", "digest": f"sha256:{d1}"},
                                                  {"id": 2, "name": "b", "digest": f"sha256:{d2}"},
                                                  {"id": 3, "name": "c", "digest": f"sha256:{d1}"}]}
        rc = main(["plan", "--repo", "o/r", "--run-id", "1", "--name", "a", "--name", "b", "--name", "c",
                   "--expect-digest", f"a={d1}", "--expect-digest", f"b={d1}", "--expect-digest", "c=",
                   "--out", str(t / "pd.json")], env=env, transport=Fake(listed), sleep=lambda s: None)
        got = (json.loads((t / "pd.json").read_text(encoding="utf-8")).get("artifacts") or {}) if rc == 0 else {}
        ids = {n: (e.get("id"), bool(e.get("reason"))) for n, e in got.items()}
        if rc != 0 or ids != {"a": (1, False), "b": (None, True), "c": (None, True)}:
            fails.append(f"plan（digest）：相符給 ID、不符與 job 沒有傳出都不給 ID 並附原因（得到 {rc}、{ids}）")
        elif "digest 不符" not in got["b"]["reason"] or "沒有傳出" not in got["c"]["reason"]:
            fails.append(f"plan（digest）：原因要寫明（得到 {got['b']['reason']!r}、{got['c']['reason']!r}）")
        tam = {n: e.get("tamper") for n, e in got.items()}
        if rc == 0 and tam != {"a": None, "b": True, "c": True}:
            fails.append(f"plan（digest）：剛好一份卻核對不過要標 tamper（#598），相符的不標（得到 {tam}）")
        # 搶先上傳的訊號只限剛好一份（#598）：零份（缺席）、預期值格式不對、同名多份都不標
        for label, count, exp, want in (("一份、預期空字串", 1, "", True), ("一份、合法 digest", 1, d1, True),
                                        ("一份、預期值格式不對", 1, "xyz", False), ("零份、合法 digest", 0, d1, False),
                                        ("零份、預期空字串", 0, "", False)):
            if is_tamper(count, exp) is not want:
                fails.append(f"is_tamper（{label}）應為 {want}")
        dup = decide(["x"], [{"id": 1, "name": "x"}, {"id": 2, "name": "x"}], None, {"x": d1})
        if dup["x"].get("tamper"):
            fails.append("decide：同名多份（重跑單一 job）不標 tamper")
        probs = gate_problems({"G1": ["a"], "G4": ["b"]}, {"a": {"id": None, "reason": "r1", "tamper": True},
                                                            "b": {"id": None, "reason": "r2"}}, None)
        if probs != {"G1": [TAMPER_MARK + "r1"], "G4": ["r2"]}:
            fails.append(f"gate_problems：只有 tamper 的原因加 TAMPER_MARK（得到 {probs}）")
        with temp_policy_root() as root:
            rep = t / "reports"
            rep.mkdir()
            (rep / "g1-gate.json").write_text("{}", encoding="utf-8")
            (t / "p2.json").write_text(json.dumps({"artifacts": {
                "a": {"id": 900, "count": 1, "reason": None}, "b": {"id": None, "count": 2, "reason": dup_reason("b", 2)}}}),
                encoding="utf-8")
            rc = main(["apply", "--plan", str(t / "p2.json"), "--gate", "G1=a", "--gate", "G4=b", "--reports-dir", str(rep),
                       "--commit", "0" * 40], env={}, policy_root=root)
            g4 = json.loads((rep / "g4-gate.json").read_text(encoding="utf-8")) if (rep / "g4-gate.json").is_file() else {}
            if rc != 0 or g4.get("status") != "incomplete" or "有 2 份" not in (g4.get("status_reason") or ""):
                fails.append(f"apply：受影響的 G4 應改寫成 incomplete 並寫明同名多份（得到 {rc}、{g4.get('status')}）")
            if TAMPER_MARK in (g4.get("status_reason") or ""):
                fails.append("apply：同名多份不是搶先上傳的訊號，不應加 TAMPER_MARK")
            if (rep / "g1-gate.json").read_text(encoding="utf-8") != "{}":
                fails.append("apply：沒有受影響的 G1 不應改寫")
            (t / "p3.json").write_text(json.dumps({"artifacts": {"c": got.get("c") or {}}}), encoding="utf-8")
            rc = main(["apply", "--plan", str(t / "p3.json"), "--gate", "G2=c", "--reports-dir", str(rep),
                       "--commit", "0" * 40], env={}, policy_root=root)
            g2 = json.loads((rep / "g2-gate.json").read_text(encoding="utf-8")) if (rep / "g2-gate.json").is_file() else {}
            if rc != 0 or g2.get("status") != "incomplete" or not (g2.get("status_reason") or "").startswith(TAMPER_MARK):
                fails.append(f"apply：tamper 的閘門要記 incomplete，原因以 TAMPER_MARK 開頭（得到 {rc}、{g2.get('status_reason')!r}）")
    return fails


if __name__ == "__main__":
    sys.exit(main())
