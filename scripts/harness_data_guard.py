#!/usr/bin/env python3
"""VibeSec /vibesec-harness 主 agent（orchestrator）資料分級守衛（AGENTS.md 規則 7，#542）。

在步驟 0 讀取任何受驗樹原始碼或工具原始輸出前執行：
  python3 scripts/harness_data_guard.py --target <path> [--threat-model docs/threat-model.yaml] \
      [--orchestrator-provider anthropic-cloud]
  python3 scripts/harness_data_guard.py selftest

規則（docs/08 §12）：
  - 只讀受信任樹 config/providers.yaml（含選用 providers.local.yaml）與目標威脅模型的 assets[].sensitivity，
    不讀受驗樹原始碼與工具原始輸出。
  - 目標沒有威脅模型、讀不到、或無有效 assets[].sensitivity → 一律視為 confidential（從嚴）。
  - 呼叫 vibesec_providers.may_send(config, orchestrator_provider, data_class) 檢核；
    不允許 → 退出碼 2（主 agent 必須停止，不讀受驗樹原文，狀態記 incomplete，指引改走純 CLI／CI 路徑或地端 orchestrator）。
"""
from __future__ import annotations
import argparse, pathlib, sys

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import yaml  # noqa: E402
import vibesec_providers  # noqa: E402
from target_profile import _UniqueKeyLoader

DATA_CLASS_ORDER = {"public": 0, "internal": 1, "confidential": 2, "pii": 3}
DEFAULT_ORCHESTRATOR = "anthropic-cloud"


def project_data_class(target_root: pathlib.Path, threat_model_rel: str = "docs/threat-model.yaml") -> tuple[str, str]:
    """依受驗專案威脅模型判定最低資料分級（docs/08 §12）；缺席／無法解析／未知分級一律視為 confidential。"""
    base = target_root.resolve()
    tm_path = (base / threat_model_rel).resolve()
    if not tm_path.is_relative_to(base) or not tm_path.is_file():
        return "confidential", f"目標缺少威脅模型 {threat_model_rel}，依 docs/08 §12 視為 confidential"
    try:
        return model_data_class(tm_path.read_text(encoding="utf-8"), threat_model_rel)
    except (OSError, UnicodeError) as e:
        return "confidential", f"威脅模型無法讀取（{type(e).__name__}），依 docs/08 §12 視為 confidential"


def model_data_class(text: str, threat_model_rel: str) -> tuple[str, str]:
    """只判斷呼叫端提供的版本，避免用工作樹替代已提交的威脅模型。"""
    try:
        doc = yaml.load(text, Loader=_UniqueKeyLoader)
    except yaml.YAMLError as e:
        return "confidential", f"威脅模型無法讀取或解析（{type(e).__name__}），依 docs/08 §12 視為 confidential"
    if not isinstance(doc, dict):
        return "confidential", "威脅模型頂層不是對映，依 docs/08 §12 視為 confidential"
    assets = doc.get("assets")
    if not isinstance(assets, list) or not assets:
        return "confidential", "威脅模型缺少 assets[]，依 docs/08 §12 視為 confidential"
    # secret 與無效項目都不能蓋掉其他資產已宣告的 pii。
    if any(isinstance(a, dict) and a.get("sensitivity") == "pii" for a in assets):
        return "pii", f"{threat_model_rel} 含 pii 資產"
    highest: str | None = None
    for a in assets:
        if not isinstance(a, dict):
            return "confidential", "威脅模型 assets[] 含無效項目，從嚴視為 confidential"
        sens = a.get("sensitivity")
        if not isinstance(sens, str) or sens not in DATA_CLASS_ORDER:
            return "confidential", f"威脅模型含未知 sensitivity {sens!r}，從嚴視為 confidential"
        if highest is None or DATA_CLASS_ORDER[sens] > DATA_CLASS_ORDER[highest]:
            highest = sens
    assert highest is not None
    return vibesec_providers.project_class(highest), f"最低 confidential，取自 {threat_model_rel} assets[].sensitivity 最高等級（{highest}）"


def check_orchestrator(config: dict, data_class: str, orchestrator_provider: str = DEFAULT_ORCHESTRATOR) -> tuple[bool, str]:
    """以 vibesec_providers.may_send 檢查主 agent 所用 provider 是否允許接收該專案資料分級（#542）。"""
    allowed, why = vibesec_providers.may_send(config, orchestrator_provider, data_class)
    if allowed:
        return True, f"允許：orchestrator={orchestrator_provider} 可接收 {data_class}"
    return (
        False,
        f"拒絕（AGENTS.md 規則 7，#542）：orchestrator={orchestrator_provider} 不可接收 {data_class}（{why}）；"
        "主 agent 不得讀取受驗樹原始碼與工具原始輸出，狀態記 incomplete，請改走純 CLI／CI 路徑（docs/08 §10(c)）或改用地端 orchestrator",
    )


def main(argv=None, *, policy_root: pathlib.Path = ROOT) -> int:
    if argv is None and sys.argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="VibeSec harness 主 agent 資料分級守衛（規則 7，#542）")
    ap.add_argument("--target", type=pathlib.Path, default=pathlib.Path("."), help="受驗專案根目錄")
    ap.add_argument("--threat-model", default="docs/threat-model.yaml", help="相對 --target 的威脅模型路徑")
    ap.add_argument("--orchestrator-provider", default=DEFAULT_ORCHESTRATOR, help="執行 harness 主 agent 的 provider 名稱")
    a = ap.parse_args(argv)
    try:
        config = vibesec_providers.load_config(policy_root)
    except Exception as e:
        print(f"無法讀取 providers.yaml（{type(e).__name__}），fail-closed 拒絕執行", file=sys.stderr)
        return 2
    data_class, dc_note = project_data_class(a.target, a.threat_model)
    ok, msg = check_orchestrator(config, data_class, a.orchestrator_provider)
    print(f"data_class={data_class}（{dc_note}）")
    print(msg)
    return 0 if ok else 2


def selftest() -> list[str]:
    import tempfile
    fails: list[str] = []
    cfg = yaml.safe_load((ROOT / "config/providers.yaml").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as d:
        t = pathlib.Path(d)
        dc, _ = project_data_class(t)
        if dc != "confidential":
            fails.append(f"缺威脅模型應為 confidential（得到 {dc}）")
        ok, _ = check_orchestrator(cfg, dc, "anthropic-cloud")
        if ok:
            fails.append("confidential 不得允許 anthropic-cloud 擔任 orchestrator")
        (t / "docs").mkdir()
        (t / "docs/threat-model.yaml").write_text("assets:\n  - id: a1\n    sensitivity: internal\n", encoding="utf-8")
        dc2, _ = project_data_class(t)
        if dc2 != "confidential":
            fails.append(f"internal 威脅模型應回 confidential（得到 {dc2}）")
        ok2, _ = check_orchestrator(cfg, dc2, "anthropic-cloud")
        if ok2:
            fails.append("專案資料不得允許 anthropic-cloud 擔任 orchestrator")
    return fails


if __name__ == "__main__":
    sys.exit(main())
