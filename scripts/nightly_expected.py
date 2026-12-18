#!/usr/bin/env python3
"""VibeSec：nightly 全量判定的「預期外的未完成原因」（#597）。

  python3 -I scripts/nightly_expected.py check --expected config/nightly/expected-incomplete.yaml \\
      --gate reports/g3-full-gate.json --sarif semgrep=<sarif> --sarif checkov=<sarif> --sarif trivy=<sarif>
  python3 -I scripts/nightly_expected.py check --expected config/nightly/expected-incomplete.yaml --gate reports/g4-gate.json
  python3 -I scripts/nightly_expected.py selftest

nightly 的 G3、G4 不在政策的 incomplete_gate_is_blocking_in_enforce，所以閘門 incomplete 時 gate_verdict 不轉紅
（#582）。G4 因 LLM 審查不在 CI 執行而永遠 incomplete、G3 因 semgrep 剖析不了部分檔案（#457、#461）而 incomplete：
這時新的未完成原因（例如 #575 的靜態控制變成 untested、新的檔案剖析失敗）和平常看起來一樣。這支腳本把閘門結果的
每個未完成原因和清單（config/nightly/expected-incomplete.yaml）比對：

- coverage 中 state 為 pending／untested 的控制：清單有（gate、control_id、state 相同）→ 預期內。
  G3 的「負責工具未完成」另看下一項：該工具的未完成全都預期內，才算預期內。
- 閘門結果 tools 中 state 不是 ran 的工具：給了 --sarif 的，讀 SARIF 判斷原因——警告以上的工具通知
  （sarif_notifications）逐則比對清單（tool、去掉目錄前綴的 rule、file，且種類是工具剖析失敗）；
  其餘原因（SARIF 讀不到、executionSuccessful=false、exitCode 非 0、缺 results、結果不是物件或解析不出規則 ID）
  一律預期外。沒給 --sarif 的工具不是 ran → 預期外。
- 閘門狀態不是 incomplete（pass、fail、not_applicable）時不比對：fail 由 gate_verdict 轉紅。

只判斷「未完成的原因是不是已知的」，不改閘門結果、不把任何控制記成 pass，也不讀或改 blocking-policy。
清單有、這次卻沒出現的項目印 ::notice::（提醒刪掉，不轉紅）。

退出碼：0 沒有預期外的原因；1 有（每則印一行 ::error::）；2 清單或閘門結果讀不到、格式不對（無法判定，incomplete ≠ pass）。
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib
import sys
import tempfile

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sarif_gate  # noqa: E402
import sarif_notifications as sn  # noqa: E402

UNFINISHED_STATES = frozenset({"pending", "untested"})
OWNER_PREFIX = "負責工具未完成："   # sarif_gate.derive 寫的原因


class InputError(Exception):
    pass


def load_expected(path: pathlib.Path) -> dict:
    """清單 → {"coverage": {(gate, control_id, state)}, "notes": {(tool, rule, file)}}；格式不對 → InputError。"""
    try:
        doc = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise InputError(f"{path} 讀不到或不是 YAML：{e}") from e
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise InputError(f"{path} 不是 version: 1 的清單")
    cov, notes = set(), set()
    for i, e in enumerate(doc.get("coverage") or []):
        if not (isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k] for k in ("gate", "control_id", "state", "reason"))):
            raise InputError(f"{path} coverage[{i}] 必須有非空的 gate、control_id、state、reason")
        if e["state"] not in UNFINISHED_STATES:
            raise InputError(f"{path} coverage[{i}] 的 state 只能是 pending 或 untested（得到 {e['state']}）")
        cov.add((e["gate"], e["control_id"], e["state"]))
    for i, e in enumerate(doc.get("tool_notifications") or []):
        if not (isinstance(e, dict) and isinstance(e.get("tool"), str) and e["tool"] and isinstance(e.get("rule"), str)
                and isinstance(e.get("file"), str) and e["file"] and isinstance(e.get("issue"), int)):
            raise InputError(f"{path} tool_notifications[{i}] 必須有非空的 tool、file，字串 rule（可為空字串）與整數 issue")
        notes.add((e["tool"], e["rule"], e["file"]))
    return {"coverage": cov, "notes": notes}


def _without_notifications(data: dict) -> dict:
    d = copy.deepcopy(data)
    for run in d["runs"]:
        for inv in run.get("invocations") or []:
            if isinstance(inv, dict):
                for field, _ in sn.NOTIFICATION_FIELDS:
                    inv.pop(field, None)
    return d


def tool_problems(tool: str, path: pathlib.Path, expected: set) -> tuple[list[str], set]:
    """一個工具的 SARIF → (預期外的原因, 比對到的清單項目)。"""
    data, problem = sn.load(path)
    if data is None:
        return [f"{tool}：{problem}"], set()
    out, seen = [], set()
    for n in sn.incomplete_notifications(data):
        key = (tool, sn.normalize_rule(n.rule), n.file)
        if n.kind in sn.PARSE_FAILURE_KINDS and key in expected:
            seen.add(key)
        else:
            where = n.file or " ".join(n.text.split())[:80] or "（沒有檔案）"
            out.append(f"{tool}：新的工具通知（{n.level}，{n.kind}／{key[1] or '（無規則）'}／{where}）")
    # 通知以外的失敗：去掉通知後交給 sarif_gate 的同一份判斷（缺 results、executionSuccessful、exitCode、無法判讀的結果）
    # 不是物件的 invocation 已由 incomplete_notifications 記成「其他通知」（預期外）
    with tempfile.TemporaryDirectory(prefix="vibesec-nightly-expected-") as d:
        p = pathlib.Path(d) / "stripped.sarif"
        p.write_text(json.dumps(_without_notifications(data)), encoding="utf-8")
        _, err = sarif_gate.read_sarif(p)
    if err:
        out.append(f"{tool}：{err.replace('stripped.sarif', path.name)}")
    return out, seen


def check(gate: dict, expected: dict, sarifs: dict[str, pathlib.Path]) -> tuple[list[str], list[str]]:
    """→ (預期外的原因, 清單有但這次沒出現的項目)。閘門不是 incomplete → 不比對。"""
    for k in ("gate", "status", "tools", "coverage"):
        if k not in gate:
            raise InputError(f"閘門結果缺 {k}")
    name = gate["gate"]
    if gate["status"] != "incomplete":
        return [], []
    bad, seen_notes, seen_cov = [], set(), set()
    tool_ok: dict[str, bool] = {}
    for t in gate["tools"]:
        tname, state = t.get("name"), t.get("state")
        if state == "ran":
            tool_ok[tname] = True
            continue
        if tname not in sarifs:
            bad.append(f"{name}：工具 {tname} 的狀態是 {state}（不是 ran）")
            tool_ok[tname] = False
            continue
        probs, seen = tool_problems(tname, sarifs[tname], expected["notes"])
        bad += [f"{name}：{p}" for p in probs]
        seen_notes |= seen
        tool_ok[tname] = not probs
    for c in gate["coverage"]:
        state = c.get("state")
        if state not in UNFINISHED_STATES:
            continue
        key = (name, c.get("control_id"), state)
        if key in expected["coverage"]:
            seen_cov.add(key)
            continue
        reason = c.get("reason") or ""
        owners = [o for o in reason[len(OWNER_PREFIX):].split("、") if o] if reason.startswith(OWNER_PREFIX) else []
        if state == "untested" and owners and all(tool_ok.get(o) is True for o in owners) \
                and all(o in sarifs for o in owners):
            continue   # 負責工具的未完成全都在清單內（工具剖析失敗）
        bad.append(f"{name}：控制 {c.get('control_id')} 是 {state}（{reason or '沒有原因'}）")
    stale = [f"{name} 控制 {k[1]} {k[2]}" for k in sorted(expected["coverage"] - seen_cov) if k[0] == name]
    stale += [f"{t} 工具通知 {r or '（無規則）'}／{f}" for t, r, f in sorted(expected["notes"] - seen_notes)
              if t in sarifs]
    return bad, stale


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    cp = sub.add_parser("check", allow_abbrev=False)
    cp.add_argument("--expected", required=True)
    cp.add_argument("--gate", required=True, help="閘門結果 JSON")
    cp.add_argument("--sarif", action="append", default=[], help="<工具名>=<sarif path>（工具名同閘門結果的 tools[].name）")
    sub.add_parser("selftest", allow_abbrev=False)
    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        return selftest()
    try:
        expected = load_expected(pathlib.Path(a.expected))
        sarifs = {}
        for s in a.sarif:
            tool, sep, path = s.partition("=")
            if not sep or not tool or not path:
                raise InputError(f"--sarif 應為 <工具名>=<path>（得到 {s}）")
            sarifs[tool] = pathlib.Path(path)
        try:
            gate = json.loads(pathlib.Path(a.gate).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            raise InputError(f"閘門結果 {a.gate} 讀不到：{e}") from e
        if not isinstance(gate, dict):
            raise InputError(f"閘門結果 {a.gate} 不是物件")
        bad, stale = check(gate, expected, sarifs)
    except InputError as e:
        print(f"::error::無法比對預期內的未完成原因：{e} → 無法判定（exit 2）")
        return 2
    for s in stale:
        print(f"::notice::預期內的未完成項目這次沒有出現，可從 {a.expected} 刪掉：{s}")
    for b in bad:
        print(f"::error::預期外的未完成原因（#597）：{b}")
    if bad:
        print(f"共 {len(bad)} 則預期外的未完成原因；確認是已知且無法在 nightly 實測的，才在 {a.expected} 加一筆（附 issue）")
        return 1
    print(f"{gate.get('gate')}：未完成的原因都在 {a.expected}" if gate.get("status") == "incomplete"
          else f"{gate.get('gate')}：狀態是 {gate.get('status')}，不比對")
    return 0


# ------------------------------------------------------------------ selftest
def selftest() -> int:
    fails = []

    def sarif(notes=(), **inv):
        return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": [],
                                              "invocations": [{"executionSuccessful": True, **inv,
                                                               "toolExecutionNotifications": list(notes)}]}]}

    parse = {"level": "warning", "message": {"text": "Other syntax error at line config/x.yaml:3:\n ..."}}
    newfile = {"level": "warning", "message": {"text": "Other syntax error at line config/new.yaml:3:\n ..."}}
    timeout = {"level": "warning", "message": {"text": "Timeout when running config.semgrep.r on config/x.yaml:\n ..."}}
    exp = {"coverage": {("G4", "VS-G4-LLM-REVIEW", "pending")}, "notes": {("semgrep", "", "config/x.yaml")}}
    g4 = lambda *cov: {"gate": "G4", "status": "incomplete", "tools": [{"name": "vibesec-g4-static", "state": "ran"}],
                       "coverage": [{"control_id": "VS-G4-LLM-REVIEW", "state": "pending"}, *cov]}
    g3 = {"gate": "G3", "status": "incomplete", "tools": [{"name": "semgrep", "state": "error"}],
          "coverage": [{"control_id": "ASVS5-V1.2", "state": "untested", "reason": "負責工具未完成：semgrep"}]}
    with tempfile.TemporaryDirectory() as d:
        def run(gate, doc=None):
            p = pathlib.Path(d) / "s.sarif"
            if doc is not None:
                p.write_text(json.dumps(doc), encoding="utf-8")
            else:
                p.unlink(missing_ok=True)
            return check(gate, exp, {"semgrep": p} if gate["gate"] == "G3" else {})
        cases = [
            ("G4 只有 LLM 審查 pending → 預期內", run(g4()), False),
            ("G4 靜態控制 untested（#575）→ 預期外", run(g4({"control_id": "VS-G4-AGENT-TOOL-ALLOWLIST", "state": "untested",
                                                            "reason": "讀檔失敗"})), True),
            ("G4 工具沒跑完 → 預期外", run(dict(g4(), tools=[{"name": "vibesec-g4-static", "state": "error"}])), True),
            ("G3 清單內的剖析失敗 → 預期內", run(g3, sarif([parse])), False),
            ("G3 新檔案剖析失敗 → 預期外", run(g3, sarif([parse, newfile])), True),
            ("G3 規則逾時（同檔）→ 預期外", run(g3, sarif([timeout])), True),
            ("G3 剖析失敗＋exitCode 2 → 預期外", run(g3, sarif([parse], executionSuccessful=None, exitCode=2)), True),
            ("G3 SARIF 缺席 → 預期外", run(g3), True),
            ("G3 untested 但沒給該工具的 SARIF → 預期外",
             (check(g3, exp, {}),), True),
        ]
        for desc, (bad, *_), want_bad in cases:
            if bool(bad) != want_bad:
                fails.append(f"{desc}：得到 {bad}")
        _, stale = run(g4())
        if stale:
            fails.append(f"G4 清單項目都出現 → 沒有待刪項目（得到 {stale}）")
        _, stale = run(g3, sarif([]))
        if not any("config/x.yaml" in s for s in stale):
            fails.append(f"清單內的通知沒出現 → 列為待刪（得到 {stale}）")
        if run(dict(g4(), status="pass"))[0]:
            fails.append("閘門不是 incomplete → 不比對")
        for bad_doc in ({"version": 2}, {"version": 1, "coverage": [{"gate": "G4", "control_id": "X", "state": "pass", "reason": "r"}]},
                        {"version": 1, "tool_notifications": [{"tool": "semgrep", "rule": "", "file": "a"}]}):
            p = pathlib.Path(d) / "e.yaml"
            p.write_text(yaml.safe_dump(bad_doc), encoding="utf-8")
            try:
                load_expected(p)
                fails.append(f"格式不對的清單應拒絕：{bad_doc}")
            except InputError:
                pass
    root = pathlib.Path(__file__).resolve().parent.parent
    try:
        load_expected(root / "config/nightly/expected-incomplete.yaml")
    except InputError as e:
        fails.append(f"repo 的清單讀不到：{e}")
    for f in fails:
        print("FAIL", f)
    print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
