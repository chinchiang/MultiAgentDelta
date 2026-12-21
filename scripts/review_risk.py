#!/usr/bin/env python3
"""VibeSec：多模型審查的高風險分類（docs/09 §5；#407、#423）。

高風險的發現至少要 vibesec.yaml review.min_families_for_high_risk 個 family 的意見（AGENTS.md 規則 6）。
scripts/g4_review.py（G4 審查紀錄）與 #318 的彙整程式（所有閘門的 findings）共用這一份分類。

用法：
  from review_risk import high_risk_reason, risk_class, rule_controls
  python3 scripts/review_risk.py selftest
"""
from __future__ import annotations
import pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CWE_MAP = ROOT / "config/catalogs/cwe-map.yaml"

# 優先序查表（scripts/priority.py，#347）的第 5 列也用這裡的分類（risk_class），不另寫一份清單。
# Authorization 類：規則在 cwe-map 的 control_ids 含 ASVS 授權章節（ASVS5-V8.*，config/catalogs/asvs-5.0-controls.yaml
# chapter V8），或 Agent 工具越權（docs/09 列為 Authorization 類，控制不在 V8）
AUTHZ_CONTROL_PREFIX = "ASVS5-V8."
AGENT_TOOL_CONTROL = "VS-G4-AGENT-TOOL-ALLOWLIST"
# 供應鏈發布信任類（registry 信任、產物簽章、provenance、Actions 高權限工作、幻覺／冷卻期套件）：明確的規則 ID 清單，
# 2026-11-29 維護者確認（#407）；2026-12-03 維護者在 #457 的 triage 決定加入 actions-curl-pipe-shell。
# 改清單 ＝ 改需要兩個 family 審查的範圍（AGENTS.md 規則 6），須維護者另外決定。
# 規則都在 G1／G3：G4 審查紀錄（schemas/g4-review.schema.json）只收 vibesec.g4.*，所以 g4_review 不會遇到；
# 執行點是 #318 的彙整程式（#423）
RELEASE_TRUST_RULES = frozenset({
    "vibesec.g1.hallucinated-package",         # 幻覺套件（registry 查無）
    "vibesec.g1.rules-file-unknown-package",   # 規則檔要求安裝 registry 查無的套件
    "vibesec.g1.cooldown-violation",           # 冷卻期
    "vibesec.g1.low-download-package",         # registry 信任的訊號（下載量、發布歷史）
    "vibesec.g1.postinstall-egress",           # 安裝鉤子外連
    "vibesec.g1.sbom-missing-provenance",      # 產物簽章／provenance
    "vibesec.g3.actions-curl-pipe-shell",      # Actions 下載後直接執行（#457）
    "vibesec.g3.actions-pull-request-target",  # Actions 高權限工作處理不可信輸入
    "vibesec.g3.actions-unpinned-action",      # 第三方 Action 未釘 SHA
})


def high_risk_reason(rule_id: str, tier: str, controls_by_rule: dict[str, set[str]] | None) -> str | None:
    """高風險的理由（None ＝ 不是高風險）。依序：blocking → 無法判斷類別時從嚴 → Authorization 類 → 供應鏈發布信任類。
    controls_by_rule：cwe-map 的 規則 → control_ids（rule_controls()）；None ＝ cwe-map 讀不到 → 從嚴；
    規則不在 cwe-map（漏登目錄）同樣無法判斷類別 → 從嚴（AGENTS.md 規則 2、3）。"""
    if tier == "blocking":
        return "blocking"
    if controls_by_rule is None:
        return "cwe-map 讀不到，無法判斷控制類別，從嚴視為高風險"
    if rule_id not in controls_by_rule:
        return "規則不在 cwe-map，無法判斷控制類別，從嚴視為高風險"
    cls = risk_class(rule_id, controls_by_rule)
    if cls == "authorization":
        ctl = controls_by_rule[rule_id]
        v8 = sorted(c for c in ctl if c.startswith(AUTHZ_CONTROL_PREFIX))
        return f"Authorization 類（{'、'.join(v8)}）" if v8 else f"Authorization 類（Agent 工具越權，{AGENT_TOOL_CONTROL}）"
    if cls == "release_trust":
        return "供應鏈發布信任類"
    return None


def risk_class(rule_id: str, controls_by_rule: dict[str, set[str]] | None) -> str | None:
    """控制類別：authorization（ASVS5-V8.* 或 Agent 工具越權）、release_trust（RELEASE_TRUST_RULES）或 None。
    與 tier 無關；cwe-map 讀不到或規則不在 cwe-map → 無法判斷授權類（None），發布信任類照清單判斷。
    high_risk_reason 與優先序查表（scripts/priority.py 第 5 列，#347）共用這一份分類。"""
    ctl = (controls_by_rule or {}).get(rule_id) or set()
    if any(c.startswith(AUTHZ_CONTROL_PREFIX) for c in ctl) or AGENT_TOOL_CONTROL in ctl:
        return "authorization"
    if rule_id in RELEASE_TRUST_RULES:
        return "release_trust"
    return None


def rule_controls(path: pathlib.Path = CWE_MAP) -> dict[str, set[str]] | None:
    """cwe-map 的 規則 → control_ids；讀不到、無法解析或格式不符 → None（high_risk_reason 從嚴）。"""
    import yaml
    try:
        rules = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("rules")
        return {str(k): {str(c) for c in ((v or {}).get("control_ids") or [])} for k, v in rules.items()}
    except (OSError, yaml.YAMLError, AttributeError, TypeError):   # 缺檔、壞 YAML、rules 不是物件、規則內容不是物件
        return None


def selftest() -> list[str]:
    fails: list[str] = []
    V8 = "Authorization 類（ASVS5-V8.3）"
    cases = [
        ("blocking 優先於控制類別", ("vibesec.g4.missing-owner-filter", "blocking", {"vibesec.g4.missing-owner-filter": {"ASVS5-V8.2"}}), "blocking"),
        ("cwe-map 讀不到 → 從嚴", ("vibesec.g4.missing-hitl", "advisory", None), "cwe-map 讀不到，無法判斷控制類別，從嚴視為高風險"),
        ("規則不在 cwe-map → 從嚴", ("vibesec.g4.missing-hitl", "advisory", {}), "規則不在 cwe-map，無法判斷控制類別，從嚴視為高風險"),
        ("ASVS5-V8.*", ("r", "advisory", {"r": {"ASVS5-V8.3", "MAESTRO-L6"}}), V8),
        ("多個 V8 依序列出", ("r", "advisory", {"r": {"ASVS5-V8.3", "ASVS5-V8.2"}}), "Authorization 類（ASVS5-V8.2、ASVS5-V8.3）"),
        ("V18 不是 V8", ("r", "advisory", {"r": {"ASVS5-V18.1"}}), None),
        ("Agent 工具越權", ("r", "advisory", {"r": {"VS-G4-AGENT-TOOL-ALLOWLIST", "LLM06:2025"}}),
         "Authorization 類（Agent 工具越權，VS-G4-AGENT-TOOL-ALLOWLIST）"),
        ("發布信任類", ("vibesec.g1.low-download-package", "advisory", {"vibesec.g1.low-download-package": {"ASVS5-V15.2"}}), "供應鏈發布信任類"),
        ("Actions 未釘 SHA 是發布信任類", ("vibesec.g3.actions-unpinned-action", "advisory", {"vibesec.g3.actions-unpinned-action": {"ASVS5-V15.1"}}),
         "供應鏈發布信任類"),
        ("都不是", ("vibesec.g4.missing-hitl", "advisory", {"vibesec.g4.missing-hitl": {"ASVS5-V2.3"}}), None),
    ]
    for label, args, want in cases:
        try:
            got = high_risk_reason(*args)
        except Exception as e:   # 紅燈要是 FAIL、不是崩潰
            got = f"例外 {type(e).__name__}: {e}"
        if got != want:
            fails.append(f"high_risk_reason「{label}」→ {want!r}（得到 {got!r}）")
    # rule_controls：本 repo 的 cwe-map 讀得到，發布信任清單的規則都在目錄裡（AGENTS.md 規則 3：ID 只能查目錄）；
    # 讀不到或格式不符 → None（交給 high_risk_reason 從嚴），不得丟例外
    import tempfile
    real = rule_controls()
    missing = sorted(RELEASE_TRUST_RULES - set(real or {}))
    if real is None or missing:
        fails.append(f"rule_controls：本 repo 的 cwe-map 要讀得到，且含發布信任清單的每條規則（缺 {missing}）")
    elif "ASVS5-V8.3" not in real.get("vibesec.g4.single-middleware-authz", set()):
        fails.append("rule_controls：single-middleware-authz 的 control_ids 應含 ASVS5-V8.3")
    with tempfile.TemporaryDirectory() as d:
        for label, text in (("缺檔", None), ("壞 YAML", "rules: [\n"), ("rules 不是物件", "rules: [a]\n"), ("規則內容不是物件", "rules:\n  r: [1]\n")):
            p = pathlib.Path(d, "cwe-map.yaml")
            if text is None:
                p.unlink(missing_ok=True)
            else:
                p.write_text(text, encoding="utf-8")
            try:
                got = rule_controls(p)
            except Exception as e:   # 紅燈要是 FAIL、不是崩潰
                got = f"例外 {type(e).__name__}"
            if got is not None:
                fails.append(f"rule_controls「{label}」→ None（得到 {got!r}）")
    # 命令列只有 selftest：其他參數（含 selftest 帶多餘參數）exit 2、不執行任何東西（#417）
    import contextlib, io
    for argv in (["--bogus"], ["selftest", "x"], []):
        with contextlib.redirect_stderr(io.StringIO()):
            rc = main(argv)
        if rc != 2:
            fails.append(f"命令列 {argv} → exit 2（得到 {rc}）")
    return fails


def main(argv: list[str]) -> int:
    if argv == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    print(__doc__.strip(), file=sys.stderr)   # 沒有其他子指令：印用法、exit 2（不認得的參數不得照常執行，#417）
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
