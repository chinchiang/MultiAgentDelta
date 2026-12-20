#!/usr/bin/env python3
"""vibesec.yaml 的鍵登記檢查（#385、ADR 0006）：每個鍵都要登記在 schemas/vibesec.schema.json，並恰好帶一種分類。

- 生效（x-vibesec-readers）：列出的讀取者檔案要存在，內容含有這個鍵的葉名字面（弱檢查，不證明真的讀了）。
- 鎖定值（x-vibesec-pinned＋x-vibesec-rule）：鍵必須存在、值必須相等；不符時報錯並引用規則。
  受信任樹（CI 為 default branch）的 schema 登記的鎖定值也一併檢查，PR 不能先把 schema 的鎖定值改掉再改設定。
- 待處理（x-vibesec-pending）：只發警告，不得列在 required；登記的待處理鍵必須是 PENDING_BASELINE 的子集。
  PENDING_BASELINE 寫在本檔：CI 的受信任 validate 用的是 default branch 的本檔，PR 不能自己放寬清單。

check(cfg, schema, root, trusted_schema=None, baseline=PENDING_BASELINE) -> (errors, warnings)
"""
from __future__ import annotations
import pathlib, sys

MARKERS = ("x-vibesec-readers", "x-vibesec-pinned", "x-vibesec-pending")

# 待處理的鍵：只減不增（#385 Q5）。新增鍵要登記成生效或鎖定值，不能先掛待處理
PENDING_BASELINE = frozenset({
    "project.name", "project.owner",            # #318
    "scoring.priority_sla_days",                 # #347
    # #386：刪除或改成敘述用
    "reports_dir", "policy_file", "providers_file", "catalogs_dir", "output", "project.languages",
    "review.enabled", "review.roles", "gates.g0_threat_model.trigger",
    "gates.g1_supply_chain.diff_aware", "gates.g1_supply_chain.popular_lists", "gates.g1_supply_chain.blacklist",
    "gates.g1_supply_chain.allowlist", "gates.g1_supply_chain.sbom_format", "gates.g1_supply_chain.tools",
    "gates.g1_supply_chain.enrich", "gates.g2_secrets.diff_aware", "gates.g2_secrets.tools", "gates.g2_secrets.config",
    "gates.g2_secrets.require_env_in_gitignore", "gates.g3_sast_iac.diff_aware", "gates.g3_sast_iac.tools",
    "gates.g3_sast_iac.semgrep_taint_mode", "gates.g4_access_control_review.diff_aware",
    "gates.g4_access_control_review.static_checks", "gates.g4_access_control_review.llm_review",
    "gates.g5_dast_api.stage", "gates.g5_dast_api.target_url_env", "gates.g5_dast_api.two_account_test",
    "gates.g5_dast_api.account_a_token_env", "gates.g5_dast_api.account_b_token_env", "gates.g6_ai_red_team.stage",
    "gates.g6_ai_red_team.promptfoo_config", "gates.g6_ai_red_team.promptfoo_tests_config",
    "gates.g6_ai_red_team.garak_config",
})


def _leaves(schema: dict, path: tuple = ()):
    """(path, 節點, 父節點的 required)。節點有分類標記就是葉；否則要有 properties（分支）。"""
    for k, node in (schema.get("properties") or {}).items():
        p = path + (k,)
        if not isinstance(node, dict):
            yield p, None, schema.get("required") or []
            continue
        if any(m in node for m in MARKERS) or "properties" not in node:
            yield p, node, schema.get("required") or []
        else:
            yield from _leaves(node, p)


def _get(cfg, path):
    cur = cfg
    for k in path:
        if not isinstance(cur, dict) or k not in cur:
            return False, None
        cur = cur[k]
    return True, cur


def pinned(schema: dict) -> dict:
    return {p: n["x-vibesec-pinned"] for p, n, _ in _leaves(schema or {}) if isinstance(n, dict) and "x-vibesec-pinned" in n}


def check(cfg, schema: dict, root: pathlib.Path, trusted_schema: dict | None = None,
          baseline: frozenset = PENDING_BASELINE) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warns: list[str] = []
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return ["jsonschema 未安裝，無法檢查 vibesec.yaml（incomplete ≠ pass）"], []
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as e:  # noqa: BLE001 — schema 不合法即報錯
        return [f"schemas/vibesec.schema.json 不是合法的 JSON Schema：{getattr(e, 'message', e)}"], []
    if not isinstance(cfg, dict):
        return ["vibesec.yaml 不是 mapping"], []
    for e in sorted(Draft202012Validator(schema).iter_errors(cfg), key=lambda e: (list(e.path), e.message)):
        where = ".".join(str(x) for x in e.path) or "(頂層)"
        errors.append(f"vibesec.yaml {where}：{e.message}")
    pending = []
    rules = {}
    for path, node, required in _leaves(schema):
        key = ".".join(path)
        if node is None:
            errors.append(f"schema {key}：節點不是物件"); continue
        marks = [m for m in MARKERS if m in node]
        if len(marks) != 1:
            errors.append(f"schema {key}：必須恰好有一種分類標記（生效／鎖定值／待處理），目前 {len(marks)} 種"); continue
        mark = marks[0]
        present, value = _get(cfg, path)
        if mark == "x-vibesec-readers":
            readers = node[mark]
            if not isinstance(readers, list) or not readers:
                errors.append(f"schema {key}：x-vibesec-readers 必須是非空清單"); continue
            for r in readers:
                f = (root / str(r))
                if not f.is_file():
                    errors.append(f"schema {key}：讀取者 {r} 不存在"); continue
                if path[-1] not in f.read_text(encoding="utf-8", errors="replace"):
                    errors.append(f"schema {key}：讀取者 {r} 不含鍵名 {path[-1]}")
        elif mark == "x-vibesec-pinned":
            rules[path] = node.get("x-vibesec-rule")
            if not node.get("x-vibesec-rule"):
                errors.append(f"schema {key}：鎖定值缺 x-vibesec-rule")
            if path[-1] not in required:
                errors.append(f"schema {key}：鎖定值必須列在 required")
        else:
            if path[-1] in required:
                errors.append(f"schema {key}：待處理的鍵不得列在 required（之後刪除它的 PR 會被受信任的 schema 擋下）")
            if key not in baseline:
                errors.append(f"schema {key}：新增的待處理鍵（{node[mark]}）；待處理清單只減不增，請登記成生效或鎖定值")
            if present:
                pending.append(f"{key}（{node[mark]}）")
    # 鎖定值：本樹 schema 與受信任 schema 的聯集都要成立
    want = dict(pinned(trusted_schema or {}))
    want.update(pinned(schema))
    for path, v in sorted(want.items()):
        key = ".".join(path)
        rule = rules.get(path) or next((n.get("x-vibesec-rule") for p, n, _ in _leaves(trusted_schema or {}) if p == path and isinstance(n, dict)), None)
        present, value = _get(cfg, path)
        if trusted_schema and path in pinned(trusted_schema) and pinned(schema).get(path, object()) != pinned(trusted_schema)[path]:
            errors.append(f"schema {key}：受信任樹登記為鎖定值 {pinned(trusted_schema)[path]!r}，本樹的 schema 不得改掉（{rule}）")
        if not present:
            errors.append(f"vibesec.yaml {key}：鎖定值被刪除（應為 {v!r}；{rule}）")
        elif value != v or type(value) is not type(v):
            errors.append(f"vibesec.yaml {key}：鎖定值是 {value!r}，應為 {v!r}（{rule}）")
    if pending:
        warns.append(f"#331：還有 {len(pending)} 個鍵待處理：" + "、".join(pending))
    return errors, warns


def selftest() -> int:
    import copy, tempfile
    fails = []
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "r.py").write_text("cooldown_days\n", encoding="utf-8")
        sch = {"type": "object", "additionalProperties": False, "required": ["s"], "properties": {
            "g": {"type": "object", "additionalProperties": False, "properties": {
                "cooldown_days": {"type": "integer", "x-vibesec-readers": ["r.py"]}}},
            "s": {"type": "object", "additionalProperties": False, "required": ["combine_scores"], "properties": {
                "combine_scores": {"type": "boolean", "x-vibesec-pinned": False, "x-vibesec-rule": "AGENTS.md 規則 4"},
                "priority_sla_days": {"type": "object", "x-vibesec-pending": "#347"}}}}}
        good = {"g": {"cooldown_days": 14}, "s": {"combine_scores": False, "priority_sla_days": {}}}

        def run(cfg=good, s=sch, trusted=None, r=root):
            return check(cfg, s, r, trusted, frozenset({"s.priority_sla_days"}))

        e, w = run()
        if e or not w:
            fails.append(f"正常設定應通過且有待處理警告：{e} {w}")
        cases = []
        c = copy.deepcopy(good); c["g"]["extra"] = 1; cases.append(("未登記的鍵", c, sch, None, "extra"))
        c = copy.deepcopy(good); c["s"]["combine_scores"] = True; cases.append(("鎖定值被改", c, sch, None, "規則 4"))
        c = copy.deepcopy(good); del c["s"]["combine_scores"]; cases.append(("鎖定值被刪", c, sch, None, "鎖定值被刪除"))
        c = copy.deepcopy(good); c["g"]["cooldown_days"] = "14"; cases.append(("型別錯", c, sch, None, "cooldown_days"))
        s = copy.deepcopy(sch); s["properties"]["g"]["properties"]["cooldown_days"]["x-vibesec-readers"] = ["nope.py"]
        cases.append(("讀取者不存在", good, s, None, "不存在"))
        (root / "empty.py").write_text("x\n", encoding="utf-8")
        s = copy.deepcopy(sch); s["properties"]["g"]["properties"]["cooldown_days"]["x-vibesec-readers"] = ["empty.py"]
        cases.append(("讀取者沒有鍵名", good, s, None, "不含鍵名"))
        s = copy.deepcopy(sch); s["properties"]["g"]["properties"]["cooldown_days"]["x-vibesec-pending"] = "#1"
        cases.append(("兩種標記", good, s, None, "恰好有一種"))
        s = copy.deepcopy(sch); s["properties"]["g"]["properties"]["new_key"] = {"type": "integer", "x-vibesec-pending": "#1"}
        cases.append(("新增待處理鍵", good, s, None, "只減不增"))
        s = copy.deepcopy(sch); s["properties"]["s"]["properties"]["combine_scores"].pop("x-vibesec-pinned")
        s["properties"]["s"]["properties"]["combine_scores"]["x-vibesec-readers"] = ["r.py"]
        c = copy.deepcopy(good); c["s"]["combine_scores"] = True
        cases.append(("PR 改掉 schema 的鎖定值", c, s, sch, "受信任樹"))
        for name, c, s, t, needle in cases:
            e, _ = run(c, s, t)
            if not any(needle in x for x in e):
                fails.append(f"{name}：應報錯（含「{needle}」），實際 {e}")
    for f in fails:
        print("FAIL", f)
    print("selftest:", "FAIL" if fails else "ok")
    return 1 if fails else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(selftest())
    print("用法：vibesec_config.py selftest（檢查由 scripts/validate.py 呼叫）", file=sys.stderr)
    sys.exit(2)
