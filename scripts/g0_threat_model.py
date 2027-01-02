#!/usr/bin/env python3
"""G0 威脅建模（本機／harness 版）— 威脅模型的確定性檢查；可用 --target 檢查其他專案的模型。

docs/01「自動化作法」的確定性部分（G0 本身是人工活動；簽核與遺漏威脅的判斷仍屬人工／LLM 審查）：
  1. 威脅模型存在、通過 schemas/threat-model.schema.json，且不是範本（docs/templates/、system.name: example-project）
  2. 致命三要素：scripts/g0_trifecta.py（mitigation 須有可驗證證據；證據檔在被檢查專案內核對，tier 取自本 repo 政策）
  3. risk_tier：宣告值不得低於 docs/01 §4 決策樹的推導值；目標是本 repo 時另須與 vibesec.yaml 的 risk_tier 一致
  4. 覆蓋對照（coverage_findings）：threats[].gate 指向的閘門須在 vibesec.yaml enabled: true（vibesec.g0.threat-gate-disabled）；
     含 LLM 但模型的 system.methodologies（目標是本 repo 時另看 vibesec.yaml gates.g0_threat_model.methodologies）
     沒有 MAESTRO（vibesec.g0.maestro-missing）；exposure public 但 threats[] 為空（vibesec.g0.threats-empty-public）。
     tier 一律由本 repo 的 blocking-policy 決定（政策未列的 vibesec.* 規則 → advisory，scripts/vibesec_policy.py）。
  5. agent 訊號（#380）：受驗樹有工具註冊、LLM SDK 相依套件或 MCP 程式碼／設定，模型卻沒有 agent 或 llm／agent／mcp_server／tool
     元件 → vibesec.g0.model-tree-mismatch（blocking）；三要素記 fail；第 3 項的推導改用「自述 or 訊號」（從嚴）。
閘門狀態（docs/01「阻擋政策」）：模型缺失／不符 schema／是範本 → incomplete；三要素未切斷、risk_tier 不一致或低於推導值、
其他 blocking 發現 → fail；否則 pass（advisory 發現只計數、寫進 g0-findings.json，不擋）。第 5 項未能完整核對
（LLM SDK 名單讀不到、受驗樹有檔案讀不到、解不了碼或無法解析）→ incomplete，其餘檢查照常判定。

--target <dir>：被檢查的 git repo 根目錄（預設本 repo）。威脅模型依序取：--threat-model 指定的檔案（操作者提供，
  可放在目標之外）→ 目標 vibesec.yaml 的 project.threat_model → 目標的 docs/threat-model.yaml。
  模型與證據檔一律從目標「追蹤中檔案」的暫存副本讀（不跟隨 symlink）：否則目標可把證據檔 symlink 到操作者本機的
  Claude Code 設定，讓 mitigation 看似已落實。外部專案沒有可對照的 vibesec.yaml，只檢查「不低於推導值」；
  G1–G4 仍以本 repo vibesec.yaml 的 risk_tier 計算 tier（tier_overrides 只升不降，結果偏嚴），差異寫進 status_reason。

用法：python3 scripts/g0_threat_model.py [--target <dir>] [--threat-model <file>] [--out-dir reports/raw/G0]
                                         [--gate reports/gates/G0.json]
      python3 scripts/g0_threat_model.py selftest
退出碼：0 pass；1 fail（有 blocking 發現或 risk_tier 不符）；2 incomplete。
"""
from __future__ import annotations
import argparse, contextlib, json, pathlib, re, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sarif_gate  # noqa: E402  缺 PyYAML 時以 exit 2 結束（無法判定，不視為通過）
from g0_trifecta import leg_cut_config_problem, policy_notes, trifecta_findings  # noqa: E402
from vibesec_policy import load_policy  # noqa: E402  tier 的唯一來源
from g3_sast import copy_tracked, _git, printable  # noqa: E402  同一份「追蹤中檔案、不跟隨 symlink」的副本與輸出轉義
from gate_result import GateRun  # noqa: E402  閘門結果的外層欄位、tool 列與時間戳（#181）
from agent_signals import AGENT_CODE_EXTS, MCP_CTX, MCP_EXTS, MCP_SKIP, TOOL_CTX, go_registrations, tool_names  # noqa: E402  G4 共用的 agent 訊號樣式（#379）
from g1_manifests import classify, parse_manifest  # noqa: E402  G1 的清單判定與解析（只認 npm／PyPI）

CONTROLS = ["VS-G0-LETHAL-TRIFECTA", "VS-G0-RISK-TIER"]

ORDER = {"L1": 1, "L2": 2, "L3": 3}
DEFAULT_MODEL = "docs/threat-model.yaml"


def derive_tier(tm: dict, contains_llm: bool) -> tuple[str, str]:
    """docs/01 §4 風險分級決策樹 → (推導值, 推導路徑)。"""
    sysm = tm.get("system") or {}
    exp, ds = sysm.get("exposure"), sysm.get("data_sensitivity")
    agents = tm.get("agents") or []
    if exp == "internal" and ds in ("none", "business") and not agents and not contains_llm:
        return "L1", f"exposure internal、data_sensitivity {ds}、無 agent、不含 LLM"
    if ds in ("pii", "sensitive_pii_or_secrets"):
        risky = [a.get("id") for a in agents if a.get("can_communicate_externally") is True and a.get("high_impact_tools")]
        if exp in ("partner", "public") and risky:
            return "L3", f"exposure {exp}、data_sensitivity {ds}、agent {'、'.join(map(str, risky))} 可對外通訊且有高影響工具"
        return "L2", f"data_sensitivity {ds}，但未同時具備對外暴露與可對外通訊、有高影響工具的 agent"
    return "L2", f"exposure {exp}、data_sensitivity {ds}（對外或處理業務資料的一般應用）"


def vibesec_tier_problems(policy_tier, model_tier, derived: str) -> list[tuple[str, str]]:
    """validate 用：vibesec.yaml 的 risk_tier（policy_tier，tier 的唯一來源）對照威脅模型宣告值與決策樹推導值 → [(error|warn, 訊息)]。
    - vibesec.yaml 沒有 risk_tier 或不合法 → error（沒有預設值，#495）。
    - 威脅模型宣告值或決策樹推導值**高於** vibesec.yaml → error：tier 以 vibesec.yaml 為準，宣告偏低會讓 L3 的升級規則消失（#495；
      以前只 warn）。調高 vibesec.yaml 的 risk_tier 是政策決定，由人類在獨立 PR 中處理（AGENTS.md 規則 1）。
    - 威脅模型宣告值低於 vibesec.yaml → warn（宣告較嚴是允許的，但兩者應一致）。"""
    if policy_tier not in ORDER:
        return [("error", f"vibesec.yaml 的 risk_tier 缺席或不合法：{policy_tier!r}（沒有預設值，須為 L1／L2／L3，#495）")]
    out = []
    higher = [f"{label} {t}" for label, t in (("威脅模型宣告", model_tier), ("決策樹推導", derived))
              if ORDER.get(t, 0) > ORDER[policy_tier]]
    if higher:
        out.append(("error", f"risk_tier：{'、'.join(higher)} 高於 vibesec.yaml 的 {policy_tier}（tier 以 vibesec.yaml 為準，"
                             "偏低會讓高層級的升級規則消失；調整 vibesec.yaml 須由人類在獨立 PR 決定，#495）"))
    elif model_tier != policy_tier:
        out.append(("warn", f"risk_tier 不一致：vibesec.yaml {policy_tier}、威脅模型 {model_tier}（vibesec.yaml 較嚴，允許）"))
    return out


def _model_contains_llm(tm: dict) -> bool:
    """外部專案沒有本 repo 的 project.contains_llm：模型有 agent 或 llm／agent 元件即視為含 LLM（從嚴）。"""
    return bool(tm.get("agents")) or any((c or {}).get("kind") in ("llm", "agent") for c in tm.get("components") or [])


COVERAGE_RULES = ("vibesec.g0.threat-gate-disabled", "vibesec.g0.maestro-missing", "vibesec.g0.threats-empty-public")

# ---------------------------------------------------------------- agent 訊號（#380）
# 受驗樹中顯示系統含有 agent 或 LLM 的證據（GLOSSARY「agent 訊號」），與威脅模型的自述比對。三類：
#   tool：agent 工具註冊（agent_signals 的 TOOL_CTX＋tool_names；範圍同 g4_static 的 allow-list lint：AGENT_CODE_EXTS，#602）
#   sdk ：相依清單裡的 LLM SDK（config/g0/llm-sdk-packages.yaml；清單經 g1_manifests 解析，只認 npm／PyPI）
#   mcp ：MCP 程式碼或設定（agent_signals 的 MCP_CTX；範圍同 g4_mcp：MCP_EXTS、略過 MCP_SKIP）
# 開發用的 agent 設定（Claude Code、Cursor、VS Code 的設定與 .mcp.json；AGENTS.md 等 markdown 本來就不掃）描述的是
# 「誰在寫這份程式」，不是「這個系統裡有沒有 agent」，不算訊號。
MISMATCH_RULE = "vibesec.g0.model-tree-mismatch"
SDK_LIST = ROOT / "config/g0/llm-sdk-packages.yaml"   # 一律從工具樹讀（受驗樹不能改自己的名單）
MODEL_AGENT_KINDS = ("llm", "agent", "mcp_server", "tool")   # 模型宣告了這些元件 → 視為已自述含 agent／LLM
# tool 也算：它是使用者處理誤報（例如測試 fixture 的 @tool）的確認方式（#380 brief 第 5 點）；但只有宣告 agents，三要素才會評估
TOOL_EXTS = AGENT_CODE_EXTS
SIGNAL_SKIP = (".git/", "_trusted/")                   # 同 g4_static 的 _skip；node_modules/ 任一層都略過
DEV_AGENT_CONFIG = (".claude/", ".cursor/", ".vscode/")
DEV_AGENT_FILES = (".mcp.json",)
SIGNAL_LABELS = {"tool": "agent 工具註冊", "sdk": "LLM SDK 相依套件", "mcp": "MCP 程式碼或設定"}
MANIFEST_BROKEN = ("無法解析", "不是 JSON 物件", "不是物件")   # g1_manifests.parse_manifest 的 bad 中代表「清單本身壞掉」的字樣


def load_sdk_list(path: pathlib.Path | None = None) -> tuple[dict | None, str | None]:
    """LLM SDK 名單 → (名單, None)；缺席、無法解析或格式不符 → (None, 原因)。不退回內建清單（AGENTS.md 規則 2）。"""
    path = SDK_LIST if path is None else path
    shown = "config/g0/llm-sdk-packages.yaml" if path == SDK_LIST else str(path)
    try:
        data = sarif_gate._yaml(path)
    except FileNotFoundError:
        return None, f"LLM SDK 名單 {shown} 不存在"
    except Exception as e:
        return None, f"LLM SDK 名單 {shown} 無法解析（{type(e).__name__}）"
    if not isinstance(data, dict):
        return None, f"LLM SDK 名單 {shown} 不是 YAML 物件"
    if not str(data.get("updated") or "").strip():
        return None, f"LLM SDK 名單 {shown} 缺 updated 欄"
    for eco in ("npm", "pypi"):
        items = data.get(eco)
        if not isinstance(items, list) or not items or not all(isinstance(x, str) and x.strip() for x in items):
            return None, f"LLM SDK 名單 {shown} 的 {eco} 必須是非空的字串清單"
    return data, None


def _norm_pkg(eco: str, name: str) -> str:
    """npm 轉小寫；PyPI 依 PEP 503 正規化（小寫，連續的 - _ . 換成 -）。"""
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "pypi" else name.lower()


def sdk_matches(sdk: dict, eco: str, name: str) -> bool:
    """套件是否在 LLM SDK 名單：精確名稱，或以 * 結尾的前綴（@scope/*、name*）。"""
    n = _norm_pkg(eco, name)
    for pat in sdk.get(eco) or []:
        p = _norm_pkg(eco, pat.strip())
        if (n.startswith(p[:-1]) if p.endswith("*") else n == p):
            return True
    return False


def tree_agent_signals(root: pathlib.Path, sdk: dict) -> tuple[dict[str, list[str]], list[str]]:
    """掃 root（受驗樹的追蹤檔副本）→ ({tool|sdk|mcp: [位置說明…]}, [無法讀取或解析的位置…])。
    讀檔失敗不得當成「沒有訊號」：回報給呼叫端記 incomplete（AGENTS.md 規則 2；不沿用 g4_mcp 讀不到就略過的寫法，#384）。"""
    signals: dict[str, list[str]] = {k: [] for k in SIGNAL_LABELS}
    problems: list[str] = []
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root).as_posix()
        if f.is_symlink() or not f.is_file() or rel.startswith(SIGNAL_SKIP) or "/node_modules/" in f"/{rel}":
            continue
        if rel.startswith(DEV_AGENT_CONFIG) or rel in DEV_AGENT_FILES:
            continue
        want_tool = rel.endswith(TOOL_EXTS)
        want_mcp = rel.endswith(MCP_EXTS) and not rel.startswith(MCP_SKIP)
        want_sdk = classify(rel).kind == "parsed"
        if not (want_tool or want_mcp or want_sdk):
            continue
        try:
            body = f.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{rel}（無法以 UTF-8 解碼）")
            continue
        except OSError as e:
            problems.append(f"{rel}（{type(e).__name__}）")
            continue
        if want_tool and (rel.endswith(".go") or TOOL_CTX.search(body)):
            if rel.endswith(".go"):
                calls = go_registrations(body)
                problems.extend(f"{rel}:{line}（Go 工具名稱無法解析）" for name, line in calls if not name)
                names = [(name, line) for name, line in calls if name]
            else:
                names = tool_names(body)
            if names:
                signals["tool"].append(f"{rel}:{names[0][1]} {names[0][0]}")
        if want_mcp:
            m = MCP_CTX.search(body)
            if m:
                signals["mcp"].append(f"{rel}:{body.count(chr(10), 0, m.start()) + 1}")
        if want_sdk:
            try:
                parsed = parse_manifest([f], root=root)
            except (OSError, ValueError) as e:
                problems.append(f"{rel}（{type(e).__name__}）")
                continue
            # 清單本身無法解析（JSON／TOML 壞掉、結構不對）→ 看不到其中的套件；非 registry 來源等其他 bad 不影響訊號判斷
            broken = [b for b in parsed.bad if any(k in b for k in MANIFEST_BROKEN)]
            if broken:
                problems.append(f"{rel}（{broken[0]}）")
            lines = body.lower().splitlines()
            for d in parsed.entries:
                if sdk_matches(sdk, d.eco, d.name):
                    n = next((i for i, ln in enumerate(lines, 1) if d.name.lower() in ln), None)
                    signals["sdk"].append(f"{rel}{f':{n}' if n else ''} {d.eco}:{d.name}")
    return signals, problems


def _model_declares_agents(tm: dict) -> bool:
    return bool(tm.get("agents")) or any((c or {}).get("kind") in MODEL_AGENT_KINDS for c in tm.get("components") or [])


def model_tree_findings(tm: dict, signals: dict, policy: "Policy") -> list[dict]:
    """受驗樹有 agent 訊號，模型卻沒有任何 agent，也沒有 llm／agent／mcp_server／tool 元件 → 一筆 model-tree-mismatch。
    只比對有無（不逐一比對工具名稱）；誤報由使用者在模型宣告對應的元件確認（docs/01）。tier 取自本 repo 的政策。"""
    if not any(signals.values()) or _model_declares_agents(tm):
        return []
    parts = [f"{SIGNAL_LABELS[k]}：{'、'.join(v[:3])}{f' 等 {len(v)} 處' if len(v) > 3 else ''}" for k, v in signals.items() if v]
    return [{"rule_id": MISMATCH_RULE, "control_id": "VS-G0-LETHAL-TRIFECTA", "policy_tier": policy.tier(MISMATCH_RULE),
             "reason": "受驗樹有 agent 訊號，但威脅模型沒有宣告任何 agent，也沒有 llm／agent／mcp_server／tool 元件（"
                       + "；".join(parts) + "）：致命三要素與風險分級都沒有評估到這些 agent，請在模型的 agents／components 宣告"}]


def coverage_findings(tm: dict, vb: dict, contains_llm: bool, external: bool = False, *, policy: "Policy") -> list[dict]:
    """docs/01「自動化作法」第 4 項與「阻擋政策」的覆蓋對照 → 發現（格式同 trifecta_findings）。
    vb：本 repo 的 vibesec.yaml（G1–G6 以它執行，外部專案也以它判斷閘門是否啟用）；external 時不看它的 methodologies
    （外部專案沒有可對照的 vibesec.yaml）。policy：本 repo 的 Policy（tier 只取本 repo 的政策，不讀被檢查專案的政策檔）。"""
    out, gates = [], (vb.get("gates") or {})
    mk = lambda rule, reason, **kw: {"rule_id": rule, "control_id": "ASVS5-V15.1", "policy_tier": policy.tier(rule), **kw, "reason": reason}
    for t in tm.get("threats") or []:
        g = (t or {}).get("gate")
        if not g:
            continue        # gate: null = 不由執行閘門驗證（接受／轉移的風險），非本檢查範圍
        key = next((k for k in gates if k.split("_")[0] == str(g).lower()), None)
        if key is None or (gates.get(key) or {}).get("enabled") is not True:
            out.append(mk(COVERAGE_RULES[0], f"threat {t.get('id')!r} 由 {g} 驗證，但 vibesec.yaml 的 "
                          + (f"gates.{key}.enabled 不是 true" if key else f"gates 沒有 {g}") + "：這條威脅實際上沒有閘門把關",
                          threat=t.get("id")))
    if contains_llm:
        lacking = [] if "MAESTRO" in ((tm.get("system") or {}).get("methodologies") or []) else ["威脅模型 system.methodologies"]
        if not external and "MAESTRO" not in ((gates.get("g0_threat_model") or {}).get("methodologies") or []):
            lacking.append("vibesec.yaml gates.g0_threat_model.methodologies")
        if lacking:
            out.append(mk(COVERAGE_RULES[1], "系統含 LLM，但" + "、".join(lacking) + " 沒有 MAESTRO：Agent／模型層的威脅（MAESTRO-L1–L7）未被系統性列舉"))
    if (tm.get("system") or {}).get("exposure") == "public" and not tm.get("threats"):
        out.append(mk(COVERAGE_RULES[2], "system.exposure 為 public，但 threats[] 為空：至少列 STRIDE 六類各一"))
    return out


def _safe_rel(rel: str) -> pathlib.PurePosixPath | None:
    p = pathlib.PurePosixPath(str(rel or ""))
    return None if not str(p) or p.is_absolute() or ".." in p.parts else p


def locate_model(copy: pathlib.Path, explicit: pathlib.Path | None, external: bool) -> tuple[pathlib.Path | None, str, str | None]:
    """回傳 (模型檔, 顯示用路徑, 找不到時的理由)。"""
    if explicit is not None:
        return (explicit, str(explicit), None) if explicit.is_file() else (None, str(explicit), f"--threat-model {explicit} 不存在")
    tried = []
    vb = copy / "vibesec.yaml"
    if vb.is_file():
        try:
            rel = ((sarif_gate._yaml(vb).get("project") or {}).get("threat_model") or "").strip()
        except Exception:
            rel = ""
        if rel:
            safe = _safe_rel(rel)
            if safe is None:
                return None, rel, f"vibesec.yaml 的 project.threat_model 路徑不安全（{rel}）"
            tried.append(str(safe))
            if (copy / safe).is_file():
                return copy / safe, str(safe), None
    if external and DEFAULT_MODEL not in tried:
        tried.append(DEFAULT_MODEL)
        if (copy / DEFAULT_MODEL).is_file():
            return copy / DEFAULT_MODEL, DEFAULT_MODEL, None
    return None, "", "threat model missing（找過：" + ("、".join(tried) or "vibesec.yaml project.threat_model 未設定") + "）"


def check(target: pathlib.Path, out_dir: pathlib.Path, threat_model: pathlib.Path | None = None,
          vibesec: dict | None = None, policy_root: pathlib.Path = ROOT, project_root=None) -> dict:
    """檢查目標專案的威脅模型並回傳 G0 gate JSON（schemas/gate-result.schema.json）。vibesec：測試用的 vibesec.yaml 內容。
    policy_root、project_root：測試用，交給 Policy（政策取自 policy_root；預設本 repo，且不讀 VIBESEC_PROJECT_ROOT）。"""
    target, out_dir = target.resolve(), out_dir.resolve()
    explicit = threat_model.resolve() if threat_model else None
    # G0 只認 ROOT 是本 repo（不讀 VIBESEC_PROJECT_ROOT）：G0 不在 CI 執行，判定程式與受驗樹不會分開。
    # G0 進 CI、判定程式與受驗樹分開時，改認 VIBESEC_PROJECT_ROOT，並重新判斷 external 的其他用途（docs/adr/0001）
    external = target != ROOT.resolve()
    vb = vibesec if vibesec is not None else sarif_gate._yaml(ROOT / "vibesec.yaml")
    policy_tier = None   # 政策讀進來才知道（policy.risk_tier，#495）；以前自己讀 vibesec.yaml、缺席時預設 L2
    out_dir.mkdir(parents=True, exist_ok=True)
    findings_ref = out_dir / "g0-findings.json"
    findings_ref.unlink(missing_ok=True)       # 不讓上一次的輸出被當成這次的結果
    # 閘門結果由 GateRun 產出（#181）：外層欄位、tool 列、時間戳只有 gate_result 一份寫法；狀態仍由 gate_verdict 判定
    # mode 取自政策（policy.mode，#200）；政策讀不到（含 mode 缺席或不合法）時 unreadable() 記 enforce
    gate = GateRun("G0", controls=CONTROLS, mode=None, scope="full", risk_tier=None)
    cov = {c: {"state": "untested", "reason": None} for c in CONTROLS}
    tool = {"state": "ran"}   # vibesec-g0 自己的 tool 列狀態：提早結束時改成 error／missing，done() 才寫進閘門結果
    reasons: list[str] = []

    def done(status: str, tier_fail: bool = False) -> dict:
        """status 只區分兩種收尾：incomplete（提早結束，reasons 是未完成原因）與完成（reasons 是附註）；
        實際狀態由 gate_verdict.verdict 判定（GateRun.result）。tier_fail（risk_tier 宣告低於推導值或與 vibesec.yaml
        不一致）不是發現、卻要讓 G0 fail：維持既有行為，以 GateRun.fail_condition 交給 verdict（findings_count 不計入；
        改成正式規則須另開政策 PR，AGENTS.md 規則 1）。"""
        gate.tool("vibesec-g0", tool["state"], output_ref=str(findings_ref))
        for cid, c in cov.items():
            reason = c["reason"]
            if c["state"] == "untested" and not reason:   # 提早結束：未實測的控制以第一個未完成原因說明
                reason = reasons[0] if reasons else None
            gate.cover(cid, c["state"], reason)
        if tier_fail:
            gate.fail_condition()
        for x in reasons:
            (gate.problem if status == "incomplete" else gate.note)(x)
        return printable(gate.result())

    policy, problem = load_policy(policy_root, project_root=project_root)   # 只建立一次；讀不到 → incomplete，不判定任何發現
    if problem:   # 控制全部 untested（原因＝problem）、tool 列只有 vibesec-g0 一列 error
        return gate.unreadable(problem, tool_name="vibesec-g0")
    gate.mode = policy.mode
    policy_tier = gate.risk_tier = policy.risk_tier   # tier 與閘門結果的 risk_tier 只取政策（#495）
    top = _git(target, "rev-parse", "--show-toplevel")
    if top is None or pathlib.Path(top).resolve() != target:
        tool["state"] = "error"
        reasons.append(f"目標不是 git repo（{printable(str(target))}）" if top is None
                       else f"--target 必須是 git repo 根目錄（{printable(top)}）")
        return done("incomplete")
    gate.commit = _git(target, "rev-parse", "HEAD")
    with tempfile.TemporaryDirectory(prefix="vibesec-g0-") as tmp:
        copy = pathlib.Path(tmp) / "vibesec-target"
        copy.mkdir()
        _, copy_problem = copy_tracked(target, copy)
        if copy_problem:
            tool["state"] = "error"
            reasons.append(copy_problem)
            return done("incomplete")
        path, shown, missing = locate_model(copy, explicit, external)
        if path is None:
            reasons.append(missing)
            return done("incomplete")
        try:
            tm = sarif_gate._yaml(path)
        except Exception as e:
            reasons.append(f"{shown} 無法解析（{type(e).__name__}）")
            return done("incomplete")
        try:
            from jsonschema import Draft202012Validator
        except ImportError:   # 工具缺席 → incomplete（不讓 ImportError 以 exit 1 被當成 fail）
            tool["state"] = "missing"
            reasons.append("工具缺席：jsonschema，無法驗證威脅模型是否符合 schema（incomplete ≠ pass）")
            return done("incomplete")
        schema = json.loads((ROOT / "schemas/threat-model.schema.json").read_text(encoding="utf-8"))
        errs = sorted(Draft202012Validator(schema).iter_errors(tm), key=str)
        if errs:
            reasons.append(f"{shown} 不符 threat-model schema：{errs[0].message} @ {'/'.join(map(str, errs[0].path)) or '(root)'}"
                           + (f"（共 {len(errs)} 處）" if len(errs) > 1 else ""))
            return done("incomplete")
        if "docs/templates/" in shown or (tm.get("system") or {}).get("name") == "example-project":
            reasons.append(f"{shown} 仍是範本（docs/templates/ 或 system.name: example-project）：G0 需要描述被檢查系統的模型")
            return done("incomplete")
        # 三要素：證據檔在被檢查專案（副本）內核對；--threat-model 指向目標之外時，證據仍以目標為準
        # blocking-policy 例外只核准給本 repo：外部專案不套用
        try:
            tm_rel = None if external else path.resolve().relative_to(copy.resolve()).as_posix()
        except ValueError:
            tm_rel = None
        # 政策例外綁定受驗樹本身（target），不綁暫存副本 copy：副本一定是外部專案，本 repo 的例外會全部失效
        # G0 不是 diff 範圍的閘門（每次都讀整份威脅模型）：scope 只影響 G1／G2；G0 例外另比對 agent 條目（#163）
        project = policy.for_project(target, scope="full")
        findings = trifecta_findings(tm, copy, tm_rel, project=project)
        # 切腳規則表（受信任樹）讀不到 → 切腳一律不採信（fail-closed），而且閘門 incomplete：缺證據不是結論（AGENTS.md 規則 2，#535）
        leg_cut_problem = leg_cut_config_problem()
        # agent 訊號（#380）：受驗樹（副本）與模型自述比對；名單或檔案讀不到 → 交叉核對未完成（incomplete），其餘照常判定
        sdk, sdk_problem = load_sdk_list(SDK_LIST)
        if sdk_problem:
            signals, signal_problems = {k: [] for k in SIGNAL_LABELS}, [f"agent 訊號未核對：{sdk_problem}"]
        else:
            signals, unread = tree_agent_signals(copy, sdk)
            signal_problems = [f"agent 訊號未完整核對：受驗樹有檔案無法讀取或解析（{'、'.join(unread[:5])}"
                               + (f" 等 {len(unread)} 個" if len(unread) > 5 else "") + "）"] if unread else []
        mismatch = model_tree_findings(tm, signals, policy)
    open_agents = [f for f in findings if f["policy_tier"] == "blocking"]
    for f in findings:
        if f.get("exception"):   # 已接受風險：照實寫進 status_reason，不讓它看起來像「已切斷」
            reasons.append(f"致命三要素未切斷：{f['agent']}（依 blocking-policy 例外降為 advisory，核准 {f['exception']['approved_by']}、"
                           f"到期 {f['exception']['expires']}）")
    reasons += policy_notes(findings, tm_rel, project)   # 命中筆數、忽略與缺 agent_id 的例外（各閘門相同的文字；外部專案 → 無）
    if open_agents:
        cov["VS-G0-LETHAL-TRIFECTA"]["state"] = "fail"
        reasons.append("致命三要素未切斷：" + "、".join(str(f["agent"]) for f in open_agents))
    elif mismatch:
        # 受驗樹有 agent 訊號、模型卻沒有 agent（#380）：不是「不適用」，是三要素沒有評估到這些 agent
        cov["VS-G0-LETHAL-TRIFECTA"].update(state="fail", reason="受驗樹有 agent 訊號，但模型沒有宣告 agent")
    elif not tm.get("agents") and signal_problems:
        # 沒有宣告 agent，但受驗樹沒能完整核對：無法確認「不適用」
        cov["VS-G0-LETHAL-TRIFECTA"].update(state="untested", reason=signal_problems[0])
    elif not tm.get("agents"):
        # 沒有任何 agent 可以評估：不是「已確認切斷」（#378）
        cov["VS-G0-LETHAL-TRIFECTA"].update(state="not_applicable", reason="威脅模型沒有宣告任何 agent，沒有可評估的致命三要素")
    else:
        cov["VS-G0-LETHAL-TRIFECTA"]["state"] = "pass"
    declared_llm = bool((vb.get("project") or {}).get("contains_llm")) if not external else _model_contains_llm(tm)
    extra = coverage_findings(tm, vb, declared_llm, external, policy=policy)
    findings += mismatch + extra
    reasons += [f"{f['rule_id']}（blocking）：{f['reason']}" for f in mismatch + extra if f["policy_tier"] == "blocking"]
    blocking = [f for f in findings if f["policy_tier"] == "blocking"]
    gate.count(blocking=len(blocking), advisory=len(findings) - len(blocking))

    declared = tm["risk_tier"]
    # 分級推導從嚴（#380）：自述不含 LLM，但受驗樹有 agent 訊號 → 視為含 LLM（推不出 L1）
    derived, why = derive_tier(tm, declared_llm or any(signals.values()))
    if not declared_llm and any(signals.values()):
        why += "（受驗樹有 agent 訊號，視為含 LLM）"
    tier_fail = []
    if ORDER[declared] < ORDER[derived]:
        tier_fail.append(f"宣告 {declared} 低於決策樹推導值 {derived}（{why}）")
    if not external and declared != policy_tier:
        tier_fail.append(f"威脅模型 {declared} 與 vibesec.yaml {policy_tier} 不一致")
    cov["VS-G0-RISK-TIER"].update(state="fail" if tier_fail else "pass", reason="；".join(tier_fail) or None)
    reasons += [f"risk_tier：{x}" for x in tier_fail]
    if external and declared != policy_tier:
        reasons.append(f"目標模型宣告 risk_tier {declared}；G1–G4 以本 repo vibesec.yaml 的 {policy_tier} 計算 tier"
                       "（tier_overrides 只升不降，結果偏嚴）")
    findings_ref.write_text(json.dumps(printable({"gate": "G0", "threat_model": shown, "risk_tier": {
        "declared": declared, "derived": derived, "derivation": why, "policy": policy_tier}, "findings": findings}),
        ensure_ascii=False, indent=2), encoding="utf-8")
    for x in signal_problems:   # 交叉核對未完成 → 閘門 incomplete；其餘檢查的結果照常保留
        gate.problem(x)
    if leg_cut_problem:
        gate.problem(f"切腳規則表無法讀取，致命三要素的切腳無法判定：{leg_cut_problem}")
    return done("complete", tier_fail=bool(tier_fail))


# ------------------------------------------------------------------ selftest
@contextlib.contextmanager
def _unreadable(name: str):
    """selftest 用：讓檔名為 name 的檔案讀取時拋 PermissionError（模擬權限、I/O 錯誤；root 身分時 chmod 000 照樣讀得到）。"""
    real = pathlib.Path.read_bytes
    def flaky(self):
        if self.name == name:
            raise PermissionError("模擬讀取失敗")
        return real(self)
    pathlib.Path.read_bytes = flaky
    try:
        yield
    finally:
        pathlib.Path.read_bytes = real


@contextlib.contextmanager
def _sdk_list_at(path: pathlib.Path):
    """selftest 用：暫時把 LLM SDK 名單換成 path（check() 讀模組層的 SDK_LIST）。"""
    global SDK_LIST
    saved, SDK_LIST = SDK_LIST, path
    try:
        yield
    finally:
        SDK_LIST = saved


def _selftest_agent_signals() -> list[str]:
    """agent 訊號（#380）：受驗樹掃描、LLM SDK 名單、與威脅模型自述的比對。
    fixture 的 @tool、mcpServers 在執行時才組出來：G4 會掃本 repo，本檔原文不得讓本 repo 命中自己（同 agent_signals.py）。"""
    fails: list[str] = []
    g = globals()
    scan, findings, load, match = (g.get(n) for n in ("tree_agent_signals", "model_tree_findings", "load_sdk_list", "sdk_matches"))
    if not all((scan, findings, load, match)):
        return ["agent 訊號：tree_agent_signals／model_tree_findings／load_sdk_list／sdk_matches 尚未實作"]
    from vibesec_policy import Policy
    at, servers = "@" + "tool", "mcp" + "Servers"
    sdk, problem = load()
    if problem or not sdk:
        return [f"agent 訊號：config/g0/llm-sdk-packages.yaml 應可載入（得到 {problem}）"]
    if not str(sdk.get("updated") or "").strip():
        fails.append("llm-sdk-packages.yaml 應有 updated 欄")
    # G4 會掃本 repo：名單與本檔的原文不得被當成 MCP 設定（帶引號的 MCP 套件前綴、mcpServers 鍵）
    for own in (SDK_LIST, pathlib.Path(__file__)):
        if MCP_CTX.search(own.read_text(encoding="utf-8")):
            fails.append(f"{own.name} 的原文不得命中 MCP_CTX（G4 會把它當成 MCP 設定）")
    # 名單比對：精確名稱、@scope/* 與 name* 前綴；PyPI 名稱正規化（PEP 503）
    for eco, name, want in [("npm", "openai", True), ("npm", "@ai-sdk/openai", True), ("npm", "@anthropic-ai/sdk", True),
                            ("npm", "ai", True), ("npm", "aiohttp", False), ("npm", "left-pad", False),
                            ("pypi", "anthropic", True), ("pypi", "langchain-core", True), ("pypi", "Llama_Index", True),
                            ("pypi", "requests", False), ("pypi", "openai-whisper-x", False)]:
        if bool(match(sdk, eco, name)) != want:
            fails.append(f"LLM SDK 名單比對 {eco}:{name} 應為 {want}")
    with tempfile.TemporaryDirectory() as d:
        bad = pathlib.Path(d, "bad.yaml")
        for label, text in [("缺席", None), ("npm 不是清單", "updated: '2026-11-28'\nnpm: openai\npypi: []\n"),
                            ("沒有 updated", "npm: [openai]\npypi: [openai]\n"), ("不是 YAML 物件", "- a\n")]:
            if text is not None:
                bad.write_text(text, encoding="utf-8")
            else:
                bad.unlink(missing_ok=True)
            got, prob = load(bad)
            if got is not None or not prob:
                fails.append(f"llm-sdk-packages.yaml {label} → 應回報問題、不回傳名單（得到 {got}、{prob}）")

    def tree(files: dict) -> tuple[dict, list]:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for rel, body in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(body, encoding="utf-8")
            return scan(root, sdk)
    kinds = lambda sig: {k for k, v in sig.items() if v}
    for label, files, want in [
            ("工具註冊（.py）", {"app/agent.py": f"{at}\ndef search_docs(q):\n    pass\n"}, {"tool"}),
            ("工具註冊（.ts，Vercel AI SDK）", {"web/tools.ts": "const tools = { lookup: tool({ execute }) }\n"}, {"tool"}),
            ("requirements 的 LLM SDK", {"requirements.txt": "requests==2.32.3\nopenai==1.40.0\n"}, {"sdk"}),
            ("package.json 的 LLM SDK", {"package.json": '{"dependencies": {"@anthropic-ai/sdk": "^0.30.0"}}\n'}, {"sdk"}),
            ("MCP 設定", {"config/mcp.json": '{"' + servers + '": {"x": {"command": "srv"}}}\n'}, {"mcp"}),
            ("一般相依、沒有工具", {"requirements.txt": "requests==2.32.3\n", "app/main.py": "print('hi')\n"}, set()),
            ("開發用的 agent 設定不算", {".claude/settings.json": '{"' + servers + '": {"x": {}}}\n',
                                     ".mcp.json": '{"' + servers + '": {"x": {}}}\n', "AGENTS.md": f"{at}\ndef search_docs(): pass\n",
                                     ".cursor/mcp.json": '{"' + servers + '": {}}\n'}, set()),
            ("node_modules 與 _trusted 不算", {"node_modules/x/index.js": "const tools = { lookup: tool({ execute }) }\n",
                                             "_trusted/scripts/a.py": f"{at}\ndef search_docs(): pass\n"}, set())]:
        sig, probs = tree(files)
        if kinds(sig) != want or probs:
            fails.append(f"agent 訊號「{label}」應得 {sorted(want) or '無'}（得到 {sorted(kinds(sig))}，問題 {probs}）")
    # 讀不到、解不了碼、清單無法解析 → 回報問題（G0 記 incomplete），不得當成沒有訊號
    with _unreadable("agent.py"):
        sig, probs = tree({"app/agent.py": f"{at}\ndef search_docs(q):\n    pass\n"})
    if not probs or "agent.py" not in " ".join(probs) or "PermissionError" not in " ".join(probs):
        fails.append(f"受驗樹的檔案讀不到 → 應回報問題（路徑與例外類型），不得當成沒有訊號（得到 {sig}、{probs}）")
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "app").mkdir()
        (pathlib.Path(d) / "app/agent.py").write_bytes(b"# \xff\xfe\n" + f"{at}\ndef search_docs(q): pass\n".encode())
        sig, probs = scan(pathlib.Path(d), sdk)
    if not probs or "UTF-8" not in " ".join(probs):
        fails.append(f"受驗樹的檔案解不了碼 → 應回報問題，不得當成沒有訊號（得到 {sig}、{probs}）")
    sig, probs = tree({"package.json": '{"dependencies": {"openai": "^4.0.0"},,}\n'})
    if not probs or "package.json" not in " ".join(probs):
        fails.append(f"相依清單無法解析（JSON 壞掉）→ 應回報問題，不得當成沒有訊號（得到 {sig}、{probs}）")
    sig, probs = tree({"requirements.txt": "openai @ git+https://github.com/x/openai-fork\nrequests==2.32.3\n"})
    if probs:
        fails.append(f"非 registry 來源的條目不是「清單壞掉」，不得記成讀不到（得到 {probs}）")
    sig, _ = tree({"requirements.txt": "requests==2.32.3\nopenai==1.40.0\n"})
    if sig["sdk"] != ["requirements.txt:2 pypi:openai"]:
        fails.append(f"LLM SDK 訊號要附行號（得到 {sig['sdk']}）")
    # 比對：受驗樹有訊號、模型沒有 agent 也沒有 llm／agent／mcp_server 元件 → 一筆 blocking 發現
    pol = Policy(ROOT)
    some = {"tool": ["app/agent.py:2 search_docs"], "sdk": [], "mcp": []}
    none = {"tool": [], "sdk": [], "mcp": []}
    bare = {"agents": [], "components": [{"id": "c", "kind": "api"}]}
    for label, tm, sig, want in [
            ("有訊號、模型沒有 agent", bare, some, 1),
            ("只有 LLM SDK、模型沒有 agent", bare, dict(none, sdk=["app/agent.py:1 pypi:openai"]), 1),
            ("只有 MCP、模型沒有 agent", bare, dict(none, mcp=["app/agent.py:1"]), 1),
            ("有訊號、模型宣告 agent", dict(bare, agents=[{"id": "a"}]), some, 0),
            ("有訊號、模型有 llm 元件", dict(bare, components=[{"id": "m", "kind": "llm"}]), some, 0),
            ("有訊號、模型有 mcp_server 元件", dict(bare, components=[{"id": "m", "kind": "mcp_server"}]), some, 0),
            ("有訊號、模型以 tool 元件確認（誤報的處理方式）", dict(bare, components=[{"id": "t", "kind": "tool"}]), some, 0),
            ("沒有訊號", bare, none, 0)]:
        got = findings(tm, sig, pol)
        if len(got) != want or any(f["rule_id"] != "vibesec.g0.model-tree-mismatch" or f["policy_tier"] != "blocking"
                                   or f["control_id"] != "VS-G0-LETHAL-TRIFECTA" or "app/agent.py" not in f["reason"] for f in got):
            fails.append(f"model_tree_findings「{label}」應得 {want} 筆 blocking 的 model-tree-mismatch（得到 {got}）")
    return fails


def selftest() -> list[str]:
    global locate_model
    from vibesec_policy import Policy
    import contextlib, io, yaml, subprocess
    from jsonschema import Draft202012Validator
    fails: list[str] = list(_selftest_agent_signals())
    schema = Draft202012Validator(json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")))
    template = sarif_gate._yaml(ROOT / "docs/templates/threat-model.yaml")

    # 決策樹（docs/01 §4）
    tm = lambda exp, ds, agents=(), comps=(): {"system": {"exposure": exp, "data_sensitivity": ds},
                                               "agents": list(agents), "components": list(comps)}
    risky = {"id": "a", "can_communicate_externally": True, "high_impact_tools": ["merge"]}
    # validate 的 risk_tier 對照（#495）：推導值或模型宣告值高於 vibesec.yaml → error；vibesec.yaml 較嚴 → warn；缺席 → error
    for decl, model, der, want in (("L2", "L3", "L2", ["error"]), ("L2", "L2", "L3", ["error"]), ("L3", "L2", "L2", ["warn"]),
                                   ("L3", "L3", "L3", []), ("L3", "L3", "L2", []), (None, "L3", "L3", ["error"]),
                                   ("l3", "L3", "L3", ["error"])):
        got = [lvl for lvl, _ in vibesec_tier_problems(decl, model, der)]
        if got != want:
            fails.append(f"vibesec_tier_problems({decl!r}, {model!r}, {der!r}) 應為 {want}（得到 {got}）")
    for case, llm, want in [(tm("internal", "business"), False, "L1"), (tm("internal", "business"), True, "L2"),
                            (tm("internal", "none", [{"id": "a"}]), False, "L2"), (tm("public", "business"), False, "L2"),
                            (tm("public", "pii"), True, "L2"), (tm("public", "pii", [risky]), True, "L3"),
                            (tm("internal", "sensitive_pii_or_secrets", [risky]), True, "L2"),
                            (tm("partner", "sensitive_pii_or_secrets", [risky]), True, "L3")]:
        if derive_tier(case, llm)[0] != want:
            fails.append(f"決策樹 {case['system']}、agents={len(case['agents'])}、llm={llm} 應推導為 {want}")

    # 覆蓋對照（docs/01 自動化作法第 4 項、阻擋政策 advisory 兩列）；舊版不產生這些發現
    vb0 = sarif_gate._yaml(ROOT / "vibesec.yaml")
    gset = lambda key, **kw: dict(vb0, gates=dict(vb0["gates"], **{key: dict(vb0["gates"][key], **kw)}))
    off, nomaestro = gset("g6_ai_red_team", enabled=False), gset("g0_threat_model", methodologies=["STRIDE"])
    th = lambda g: {"id": "t1", "gate": g}
    base = {"system": {"exposure": "public", "methodologies": ["STRIDE", "MAESTRO"]}, "threats": [th("G6")]}
    sysm = lambda **kw: dict(base, system=dict(base["system"], **kw))
    for label, model, vbx, llm, ext, want in [
            ("覆蓋完整", base, vb0, True, False, set()),
            ("threat 指向停用的 G6", base, off, True, False, {"vibesec.g0.threat-gate-disabled"}),
            ("外部專案也以本 repo 的閘門設定判斷", base, off, True, True, {"vibesec.g0.threat-gate-disabled"}),
            ("gate: null 不檢查", dict(base, threats=[th(None)]), off, True, False, set()),
            ("含 LLM、模型無 MAESTRO", sysm(methodologies=["STRIDE"]), vb0, True, False, {"vibesec.g0.maestro-missing"}),
            ("含 LLM、模型未填 methodologies", dict(base, system={"exposure": "public"}), vb0, True, False, {"vibesec.g0.maestro-missing"}),
            ("含 LLM、vibesec.yaml methodologies 無 MAESTRO", base, nomaestro, True, False, {"vibesec.g0.maestro-missing"}),
            ("外部專案不看本 repo 的 methodologies", base, nomaestro, True, True, set()),
            ("不含 LLM 不要求 MAESTRO", sysm(methodologies=["STRIDE"]), nomaestro, False, False, set()),
            ("public 但 threats 為空", dict(base, threats=[]), vb0, True, False, {"vibesec.g0.threats-empty-public"}),
            ("internal 且 threats 為空", dict(base, threats=[], system=dict(base["system"], exposure="internal")), vb0, True, False, set())]:
        got = coverage_findings(model, vbx, llm, ext, policy=Policy(ROOT))
        if {f["rule_id"] for f in got} != want or any(f["policy_tier"] != "advisory" for f in got):
            fails.append(f"覆蓋對照「{label}」應得 {sorted(want) or '無發現'}（advisory），得到 {[(f['rule_id'], f['policy_tier']) for f in got]}")

    git = lambda d, *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=d,
                                       capture_output=True, check=True, text=True, encoding="utf-8")

    def run(target, out, **kw):
        g = check(target, out, **kw)
        errs = list(schema.iter_errors(g))
        if errs:
            fails.append(f"gate JSON 不符 schema：{errs[0].message}")
        return g

    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        repo, out, outside = D / "proj", D / "out", D / "outside"
        repo.mkdir(); outside.mkdir()
        (repo / "README.md").write_text("x\n")
        git(repo, "init", "-q"); git(repo, "add", "-A"); git(repo, "commit", "-qm", "c0")

        def commit_model(model, path=DEFAULT_MODEL):
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text(yaml.safe_dump(model, allow_unicode=True), encoding="utf-8")
            git(repo, "add", "-A"); git(repo, "commit", "-qm", "model")

        g = run(repo, out)
        if g["status"] != "incomplete" or "threat model missing" not in (g["status_reason"] or ""):
            fails.append(f"外部專案沒有威脅模型 → incomplete、threat model missing（得到 {g['status']}：{g['status_reason']}）")
        commit_model(template)
        g = run(repo, out)
        if g["status"] != "incomplete" or "範本" not in (g["status_reason"] or ""):
            fails.append("模型仍是範本 → incomplete")
        good = dict(template, system=dict(template["system"], name="proj"))
        (repo / ".claude").mkdir()                # 範本的 egress_allowlist 證據（docs/01 §5：切腳也要可驗證）
        # 切對外通訊要 deny 整個 Bash 與 Web 工具（config/g0/leg-cuts.yaml，#535）
        (repo / ".claude/settings.json").write_text(json.dumps({"permissions": {"deny": ["Bash", "WebFetch", "WebSearch"]}}))
        commit_model(good)
        g = run(repo, out)
        head = git(repo, "rev-parse", "HEAD").stdout.strip()
        if g["status"] != "pass" or g["commit"] != head:
            fails.append(f"合規的模型（已切腳、L2 = 推導值）→ pass，commit 取目標 HEAD（得到 {g['status']}：{g['status_reason']}）")
        if "G1–G4 以本 repo" not in (g["status_reason"] or ""):
            fails.append("外部模型的 risk_tier 與本 repo 不同 → status_reason 註明 G1–G4 的 tier 來源")
        got = json.loads((out / "g0-findings.json").read_text())["findings"]
        if g["findings_count"] != {"blocking": 0, "advisory": 1} or [f["rule_id"] for f in got] != ["vibesec.g0.threats-empty-public"]:
            fails.append(f"範本衍生模型 exposure public、threats 為空 → advisory 一筆，仍 pass（得到 {g['findings_count']}）")
        # 三要素控制（#378）：有 agent 且都切腳 → pass；沒有 agent → not_applicable（附理由），閘門狀態不受影響；
        # 有 agent 但沒有一個三要素全成立 → 仍是 pass（每個 agent 都評估過）
        tri = lambda g: next(((c["state"], c["reason"]) for c in g["coverage"] if c["control_id"] == "VS-G0-LETHAL-TRIFECTA"),
                             (None, None))
        if tri(g)[0] != "pass":
            fails.append(f"agent 三要素已切腳 → VS-G0-LETHAL-TRIFECTA pass（得到 {tri(g)}）")
        commit_model(dict(good, agents=[]))
        g = run(repo, out)
        st, why = tri(g)
        if st != "not_applicable" or not (why or "").strip() or g["status"] != "pass":
            fails.append(f"沒有 agent → VS-G0-LETHAL-TRIFECTA not_applicable 且附理由、閘門仍 pass（得到 {(st, why)}，{g['status']}）")
        commit_model(dict(good, agents=[dict(good["agents"][0], can_communicate_externally=False)]))
        g = run(repo, out)
        if tri(g)[0] != "pass" or g["status"] != "pass":
            fails.append(f"有 agent 但沒有一個三要素全成立 → 仍是 pass（得到 {tri(g)}，{g['status']}）")
        # agent 訊號（#380）：模型自稱 internal／business、沒有 agent 也沒有 LLM 元件（自述可推出 L1），
        # 受驗樹卻註冊了 agent 工具 → model-tree-mismatch（blocking）、三要素 fail、推導值從嚴（不是 L1）
        plain = dict(good, system=dict(good["system"], exposure="internal", data_sensitivity="business"), agents=[],
                     components=[c for c in good["components"] if c["kind"] not in ("llm", "agent", "mcp_server", "tool")],
                     flows=[f for f in good["flows"] if "c-agent" not in (f["from"], f["to"])], risk_tier="L1")
        commit_model(plain)
        g = run(repo, out)
        st, why = tri(g)
        if g["status"] != "pass" or st != "not_applicable":
            fails.append(f"自述 L1、受驗樹沒有 agent 訊號 → pass、三要素 not_applicable（得到 {g['status']}、{(st, why)}：{g['status_reason']}）")
        (repo / "app").mkdir(exist_ok=True)
        (repo / "app/agent.py").write_text("@" + "tool\ndef search_docs(q):\n    pass\n", encoding="utf-8")
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "agent tool")
        g = run(repo, out)
        st, why = tri(g)
        got = json.loads((out / "g0-findings.json").read_text())["findings"] if (out / "g0-findings.json").is_file() else []
        mism = [f for f in got if f["rule_id"] == "vibesec.g0.model-tree-mismatch"]
        if g["status"] != "fail" or len(mism) != 1 or mism[0]["policy_tier"] != "blocking" or g["findings_count"]["blocking"] < 1:
            fails.append(f"受驗樹有 agent 工具、模型沒有 agent → model-tree-mismatch（blocking）、fail（得到 {g['status']}，{g['findings_count']}）")
        if st != "fail" or "agent 訊號" not in (why or ""):
            fails.append(f"受驗樹有 agent 訊號、模型沒有 agent → VS-G0-LETHAL-TRIFECTA fail 並寫明理由（得到 {(st, why)}）")
        if "推導值 L2" not in (g["status_reason"] or ""):
            fails.append(f"受驗樹有 agent 訊號 → 分級推導從嚴，宣告 L1 低於推導值 L2（得到 {g['status_reason']}）")
        with _unreadable("agent.py"):   # 受驗樹有檔案讀不到 → 交叉核對未完成，不得當成沒有訊號
            g = run(repo, out)
        st, why = tri(g)
        if g["status"] != "incomplete" or st != "untested" or "agent.py" not in (g["status_reason"] or ""):
            fails.append(f"受驗樹有檔案讀不到 → incomplete，沒有 agent 的三要素記 untested（得到 {g['status']}、{(st, why)}：{g['status_reason']}）")
        with _sdk_list_at(repo / "no-such-llm-sdk-packages.yaml"):   # 名單讀不到 → 交叉核對未完成
            g = run(repo, out)
        st, why = tri(g)
        if g["status"] != "incomplete" or "llm-sdk-packages" not in (g["status_reason"] or "") or st != "untested":
            fails.append(f"LLM SDK 名單讀不到 → incomplete，沒有 agent 的三要素記 untested（得到 {g['status']}、{(st, why)}：{g['status_reason']}）")
        git(repo, "rm", "-q", "app/agent.py"); git(repo, "commit", "-qm", "rm agent tool")
        # 模型有宣告 agent（三要素照常判定為 pass）時，名單讀不到仍要讓閘門 incomplete：靠未完成原因，不靠三要素的 untested
        commit_model(good)
        with _sdk_list_at(repo / "no-such-llm-sdk-packages.yaml"):
            g = run(repo, out)
        if g["status"] != "incomplete" or tri(g)[0] != "pass" or "llm-sdk-packages" not in (g["status_reason"] or ""):
            fails.append(f"模型有 agent、LLM SDK 名單讀不到 → 三要素照常 pass，但閘門 incomplete（得到 {g['status']}、{tri(g)}）")
        commit_model(dict(good, risk_tier="L1"))
        g = run(repo, out)
        rt = next(c for c in g["coverage"] if c["control_id"] == "VS-G0-RISK-TIER")
        if g["status"] != "fail" or rt["state"] != "fail" or "推導值 L2" not in (g["status_reason"] or ""):
            fails.append("宣告 L1 但決策樹推導 L2 → fail（附推導路徑）")
        saved = sys.modules.get("jsonschema")
        sys.modules["jsonschema"] = None          # 模擬 jsonschema 未安裝（import 會拋 ImportError）
        try:
            g = check(repo, out)
        except Exception as e:
            g = {"status": f"例外 {type(e).__name__}", "tools": [{}], "status_reason": None}
        finally:
            sys.modules["jsonschema"] = saved
        if g["status"] != "incomplete" or g["tools"][0].get("state") != "missing" or "jsonschema" not in (g["status_reason"] or ""):
            fails.append(f"缺 jsonschema → incomplete（tools state missing），不是例外或 fail（得到 {g['status']}）")
        commit_model({"system": {"name": "proj"}})
        g = run(repo, out)
        if g["status"] != "incomplete" or "schema" not in (g["status_reason"] or ""):
            fails.append("不符 schema → incomplete")
        # 三要素未切斷：證據檔是指向目標之外的 symlink（例如操作者本機的 Claude Code 設定）→ 不採信；目標的政策檔不得降級
        (outside / "settings.json").write_text(json.dumps({"permissions": {"deny": ["Bash", "WebFetch", "WebSearch"]}}))
        (repo / ".claude/settings.json").unlink()
        (repo / ".claude/settings.json").symlink_to(outside / "settings.json")
        (repo / "config/policy").mkdir(parents=True)
        (repo / "config/policy/blocking-policy.yaml").write_text(
            "version: 1\ndefault_tier: advisory\nblocking: []\nadvisory: [{rule_id: vibesec.g0.lethal-trifecta-open}]\n")
        agent = dict(good["agents"][0], trifecta_leg_cut=None, mitigations=["tool_allowlist"],
                     mitigation_evidence={"tool_allowlist": [{"kind": "claude_permission", "ref": ".claude/settings.json",
                                                               "rules": ["Bash", "WebFetch", "WebSearch"]}]})
        commit_model(dict(good, agents=[agent]))
        g = run(repo, out)
        if g["status"] != "fail" or g["findings_count"]["blocking"] != 1:
            fails.append(f"證據檔 symlink 到目標之外不採信；tier 取本 repo 政策 → blocking、fail（得到 {g['status']}，{g['findings_count']}）")
        if tri(g)[0] != "fail":
            fails.append(f"有未切斷的 agent → VS-G0-LETHAL-TRIFECTA fail（得到 {tri(g)}）")
        # 證據是目標內真正追蹤的檔案 → mitigation 成立（切腳的 tool_allowlist 只採信 deny；ask 是 human_in_the_loop）
        (repo / ".claude/settings.json").unlink()
        (repo / ".claude/settings.json").write_text(json.dumps({"permissions": {"deny": ["Bash", "WebFetch", "WebSearch"]}}))
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "real evidence")
        g = run(repo, out)
        if g["status"] != "pass":
            fails.append(f"證據檔是目標追蹤中的檔案 → mitigation 成立、pass（得到 {g['status']}：{g['status_reason']}）")
        # 切腳規則表（受信任樹）讀不到 → 切腳不採信（發現 blocking），並把規則表列為未完成項目寫進 status_reason：
        # 絕不是 pass；fail 優先於 incomplete，未完成的原因照樣看得到（AGENTS.md 規則 2，#535）
        import g0_trifecta
        saved_lc, g0_trifecta.LEG_CUT_CONFIG = g0_trifecta.LEG_CUT_CONFIG, D / "no-such-leg-cuts.yaml"
        try:
            g = run(repo, out)
        finally:
            g0_trifecta.LEG_CUT_CONFIG = saved_lc
        if g["status"] != "fail" or "另有未完成項目：切腳規則表無法讀取" not in (g["status_reason"] or ""):
            fails.append(f"切腳規則表讀不到 → fail，並列出未完成項目：切腳規則表（得到 {g['status']}：{g['status_reason']}）")
        # --threat-model 指向目標之外的檔案；目標 vibesec.yaml 的路徑不得跳出目標
        ext = D / "beta-threat-model.yaml"
        ext.write_text(yaml.safe_dump(dict(good, risk_tier="L1"), allow_unicode=True), encoding="utf-8")
        g = run(repo, out, threat_model=ext)
        if g["status"] != "fail" or str(ext) not in json.loads((out / "g0-findings.json").read_text())["threat_model"]:
            fails.append("--threat-model 指定的檔案優先（可放在目標之外）")
        (repo / "vibesec.yaml").write_text("project:\n  threat_model: ../outside/settings.json\n")
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "escape")
        g = run(repo, out)
        if g["status"] != "incomplete" or "不安全" not in (g["status_reason"] or ""):
            fails.append("目標 vibesec.yaml 的 project.threat_model 跳出目標 → incomplete")
        g = run(repo / ".claude", out)
        if g["status"] != "incomplete" or "根目錄" not in (g["status_reason"] or ""):
            fails.append("--target 不是 repo 根目錄 → incomplete")
        if git(repo, "status", "--porcelain").stdout.strip():
            fails.append("檢查不得改動被測專案的工作目錄")
    with tempfile.TemporaryDirectory() as d:
        g = run(ROOT, pathlib.Path(d))
        # 本 repo：不得有 blocking；advisory 只能是 blocking-policy 核准、未過期的已接受風險（c-claude，例外到期即恢復 blocking）
        unexcepted = [f for f in json.loads((pathlib.Path(d) / "g0-findings.json").read_text())["findings"] if not f.get("exception")]
        if g["status"] != "pass" or g["findings_count"]["blocking"] or unexcepted:
            fails.append(f"本 repo 的威脅模型 → pass、除已核准例外外無發現（得到 {g['status']}，{g['findings_count']}：{g['status_reason']}）")
        g = run(ROOT, pathlib.Path(d), vibesec=gset("g4_access_control_review", enabled=False))
        if g["status"] != "pass" or g["findings_count"]["advisory"] < 1:
            fails.append(f"本 repo：G4 停用但 threats 指向 G4 → advisory（不擋），得到 {g['status']}，{g['findings_count']}")
        # risk_tier 只取政策（#495）：改受信任政策的 vibesec.yaml，不是 vibesec= 注入的內容
        from vibesec_policy import temp_policy_root as _tpr
        with _tpr() as pr:
            vb = dict(sarif_gate._yaml(pr / "vibesec.yaml"), risk_tier="L2")
            (pr / "vibesec.yaml").write_text(yaml.safe_dump(vb, allow_unicode=True), encoding="utf-8")
            g = run(ROOT, pathlib.Path(d), policy_root=pr)
            if g["status"] != "fail" or "不一致" not in (g["status_reason"] or "") or g.get("risk_tier") != "L2":
                fails.append(f"本 repo：威脅模型與 vibesec.yaml 的 risk_tier 不一致 → fail（得到 {g['status']}、{g.get('risk_tier')!r}）")
            # 注入的 vibesec= 不再決定 tier：政策是 L3 時，注入 L2 也不影響（以前 G0 自己讀 vibesec.yaml）
            g = run(ROOT, pathlib.Path(d), vibesec=vb)
            if g.get("risk_tier") != "L3":
                fails.append(f"G0 的 risk_tier 只取政策，不取 vibesec= 注入的內容（#495，得到 {g.get('risk_tier')!r}）")
        # risk_tier 缺席 → 政策讀不到 → incomplete、寫明原因，不以 L2 計算（#495）
        with _tpr() as pr:
            vb = {k: v for k, v in sarif_gate._yaml(pr / "vibesec.yaml").items() if k != "risk_tier"}
            (pr / "vibesec.yaml").write_text(yaml.safe_dump(vb, allow_unicode=True), encoding="utf-8")
            g = run(ROOT, pathlib.Path(d), policy_root=pr)
            if g["status"] != "incomplete" or "沒有 risk_tier" not in (g["status_reason"] or "") or "risk_tier" in g:
                fails.append(f"vibesec.yaml 沒有 risk_tier → G0 incomplete 並寫明原因（#495，得到 {g['status']}：{g['status_reason']}）")
    # 例外的回報（#158）：命中 → finding.exception 固定 5 欄、status_reason 註明筆數；忽略與缺 agent_id 的例外
    # 寫進 status_reason（只列 G0 的規則），不再附加在 finding.reason。政策指向暫存檔，不依賴本 repo 現有例外的到期日
    import g0_trifecta
    from vibesec_policy import temp_policy_root
    rule = g0_trifecta.RULE
    base = {"rule_id": rule, "path_glob": "docs/threat-model.yaml", "reason": "selftest", "approved_by": "o"}
    with temp_policy_root([dict(base, agent_id="c-claude", expires="2099-01-01"),
                           dict(base, agent_id="other", expires="2020-01-01"),
                           dict(base, expires="2099-01-01"),
                           {"rule_id": "vibesec.g1.cooldown-violation", "path_glob": "x/**", "reason": "r", "approved_by": "o",
                            "expires": "2020-01-01"}]) as PR, tempfile.TemporaryDirectory() as d:
        # 暫存政策檔與受驗樹（本 repo）分開：以 project_root 指出受驗樹，與 CI 的 _trusted/ 加 workspace 同一種情況。
        # 政策樹也放一份同路徑的威脅模型（CI 的 repo-validate 以 sparse checkout 取出）：G0 例外要 agent 條目與它相同（#163）
        (PR / "docs").mkdir(exist_ok=True)
        (PR / "docs/threat-model.yaml").write_bytes((ROOT / "docs/threat-model.yaml").read_bytes())
        g = run(ROOT, pathlib.Path(d), policy_root=PR, project_root=ROOT)
        why = g["status_reason"] or ""
        fs = [f for f in json.loads((pathlib.Path(d) / "g0-findings.json").read_text())["findings"] if f["rule_id"] == rule]
        want = {"path_glob": "docs/threat-model.yaml", "reason": "selftest", "approved_by": "o", "expires": "2099-01-01", "agent_id": "c-claude"}
        if [f.get("exception") for f in fs] != [want]:
            fails.append(f"G0 命中例外 → finding.exception 固定 5 欄（含 reason）：{[f.get('exception') for f in fs]}")
        if "1 筆命中 blocking-policy 例外（blocking 降為 advisory，發現保留）" not in why:
            fails.append(f"G0 status_reason 註明命中筆數：{why}")
        if (f"忽略的例外：{rule} @ docs/threat-model.yaml：已於 2020-01-01 過期；"
                f"{rule} @ docs/threat-model.yaml：G0 例外缺 agent_id，未套用") not in why or "cooldown" in why:
            fails.append(f"G0 status_reason 列出本閘門忽略與缺 agent_id 的例外、不列其他閘門的：{why}")
        if any("過期" in f["reason"] or "缺 agent_id" in f["reason"] for f in fs):
            fails.append(f"忽略的例外不再附加在 finding.reason：{[f['reason'] for f in fs]}")
    # 政策檔讀不到 → 進入點就停：G0 incomplete 並寫明未完成原因、沒有任何發現、控制 untested。
    # 以前 tier 退回 blocking 照樣判定，而且沒有發現時根本不讀政策，G0 報 pass（fail-open）
    from vibesec_policy import POLICY_UNREADABLE, broken_policy_root
    with broken_policy_root() as pr, tempfile.TemporaryDirectory() as d:
        g = run(ROOT, pathlib.Path(d), policy_root=pr)
        if g["status"] != "incomplete" or not (g["status_reason"] or "").startswith(POLICY_UNREADABLE + "（") \
                or g["findings_count"] != {"blocking": 0, "advisory": 0} or {c["state"] for c in g["coverage"]} != {"untested"} \
                or (pathlib.Path(d) / "g0-findings.json").exists():
            fails.append(f"政策檔讀不到 → G0 incomplete、寫明原因、沒有發現、控制 untested（得到 {g['status']}：{g['status_reason']}）")
        # 接線（#181）：閘門結果由 GateRun.unreadable 產出 → 自己的 tool 列 error（output_ref null）、宣告的控制依序 untested 並寫明原因
        import gate_result
        if g["tools"] != [gate_result.tool("vibesec-g0", "error")] \
                or [(c["control_id"], c["state"], (c["reason"] or "").startswith(POLICY_UNREADABLE)) for c in g["coverage"]] \
                != [("VS-G0-LETHAL-TRIFECTA", "untested", True), ("VS-G0-RISK-TIER", "untested", True)]:
            fails.append(f"政策檔讀不到 → tool 列只有 vibesec-g0 一列 error、控制依序 untested 並寫明原因（得到 {g['tools']}、{g['coverage']}）")
    # risk_tier 打錯 → load_policy 回報政策讀不到 → 照樣寫出 incomplete 閘門結果、省略 risk_tier 欄位，不拋例外（#181 決定）
    from vibesec_policy import temp_policy_root
    with temp_policy_root() as pr, tempfile.TemporaryDirectory() as d:
        vb = dict(sarif_gate._yaml(pr / "vibesec.yaml"), risk_tier="l3")
        (pr / "vibesec.yaml").write_text(yaml.safe_dump(vb, allow_unicode=True), encoding="utf-8")
        try:
            g = run(ROOT, pathlib.Path(d), policy_root=pr, vibesec=vb)
            if g["status"] != "incomplete" or "risk_tier" in g:
                fails.append(f"risk_tier 打錯 → incomplete、沒有 risk_tier 欄位（得到 {g['status']}、{g.get('risk_tier')!r}）")
        except Exception as e:
            fails.append(f"risk_tier 打錯 → 不得拋例外（得到 {type(e).__name__}：{e}）")
    # mode 缺席或不合法（#190、#200）：受信任政策（policy_root）的 vibesec.yaml 缺 mode 或不合法 → load_policy 回報政策讀不到 →
    # 照樣寫出 incomplete 閘門結果：mode 記 enforce、控制全部 untested、tool 列只有一列 error、不讀威脅模型；退出碼 2。
    # 以前缺席時默默記成 shadow、照常判定，不合法時拋例外。閘門結果的 mode 取自政策，不取自 vibesec= 注入的內容
    from vibesec_policy import POLICY_UNREADABLE, set_mode_line, temp_policy_root
    import gate_result
    real_locate, located = locate_model, []

    def counting_locate(*a, **kw):
        located.append(a)
        return real_locate(*a, **kw)
    locate_model = counting_locate
    try:
        with temp_policy_root() as pr:
            vbp, text = pr / "vibesec.yaml", (pr / "vibesec.yaml").read_text(encoding="utf-8")

            def set_mode(line):   # 每一輪都從原本的內容改起（拿掉 mode 之後下一輪仍找得到）
                vbp.write_text(text, encoding="utf-8")
                set_mode_line(vbp, line)
            for label, line in [("缺席", ""), ("x", "mode: x"), ("Enforce", "mode: Enforce"), ("空字串", 'mode: ""')]:
                set_mode(line)
                located.clear()
                with tempfile.TemporaryDirectory() as d:
                    try:
                        g = run(ROOT, pathlib.Path(d), policy_root=pr)
                    except Exception as e:
                        fails.append(f"mode {label} → 不得拋例外（得到 {type(e).__name__}：{e}）"); continue
                    findings_written = (pathlib.Path(d) / "g0-findings.json").exists()
                why = g["status_reason"] or ""
                if g["status"] != "incomplete" or not why.startswith(POLICY_UNREADABLE + "（") or "mode" not in why \
                        or g["mode"] != "enforce" \
                        or [(c["control_id"], c["state"], "mode" in (c["reason"] or "")) for c in g["coverage"]] \
                        != [("VS-G0-LETHAL-TRIFECTA", "untested", True), ("VS-G0-RISK-TIER", "untested", True)] \
                        or g["tools"] != [gate_result.tool("vibesec-g0", "error")] or located or findings_written:
                    fails.append(f"mode {label} → incomplete（政策讀不到並寫明 mode 的問題）、mode 記 enforce、控制全部 untested、"
                                 f"tool 列只有一列 error、不讀威脅模型（得到 {g['status']}：{why}、mode={g['mode']}、讀了 {len(located)} 次）")
                # 退出碼：經 main()，進入點的政策換成這份暫存政策
                real_load = globals()["load_policy"]
                globals()["load_policy"] = lambda root, **kw: real_load(pr, **kw)
                try:
                    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
                        try:
                            code = main(["--out-dir", d, "--gate", str(pathlib.Path(d) / "G0.json")])
                            gm = json.loads((pathlib.Path(d) / "G0.json").read_text(encoding="utf-8"))
                        except Exception as e:
                            code, gm = f"例外 {type(e).__name__}", {"status": None}
                finally:
                    globals()["load_policy"] = real_load
                if code != 2 or gm["status"] != "incomplete":
                    fails.append(f"mode {label} → main 退出碼 2（同政策讀不到）、寫出 incomplete 閘門結果（得到 {code}、{gm['status']}）")
            # 合法的 mode 照常判定；閘門結果的 mode 取自政策（vibesec= 注入的內容是 shadow 時也一樣）
            for m in ("shadow", "enforce"):
                set_mode(f"mode: {m}")
                with tempfile.TemporaryDirectory() as d:
                    g = run(ROOT, pathlib.Path(d), policy_root=pr, project_root=ROOT, vibesec=dict(sarif_gate._yaml(ROOT / "vibesec.yaml"), mode="shadow"))
                # 暫存政策沒有例外（temp_policy_root 預設清空），c-claude 的致命三要素是 blocking → fail；重點是照常判定
                if g["status"] not in ("pass", "fail") or g["mode"] != m or POLICY_UNREADABLE in (g["status_reason"] or ""):
                    fails.append(f"mode {m} → 照常判定、閘門結果的 mode 取自政策（得到 {g['status']}、mode={g['mode']}）")
        # #310：受驗樹追蹤檔無法複製時，即使提供外部 --threat-model 仍須記 incomplete
        with tempfile.TemporaryDirectory() as d:
            D = pathlib.Path(d)
            repo, tm_p = D / "r", D / "tm.yaml"
            repo.mkdir()
            (repo / "f.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "init", "-q"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "c"], cwd=repo, check=True, capture_output=True)
            clean_tm = dict(template, system=dict(template["system"], name="clean-g0"), agents=[],
                            components=[c for c in template["components"] if c["kind"] not in ("llm", "agent")],
                            flows=[f for f in template["flows"] if "c-agent" not in (f["from"], f["to"])])
            tm_p.write_text(yaml.safe_dump(clean_tm, allow_unicode=True), encoding="utf-8")
            (repo / "f.py").unlink(); (repo / "f.py").mkdir()
            locate_model = real_locate
            try:
                ge = check(repo, D / "out", threat_model=tm_p)
                if ge["status"] != "incomplete" or ge["tools"][0]["state"] != "error" or "f.py" not in (ge["status_reason"] or ""):
                    fails.append(f"G0 追蹤檔無法複製應記 incomplete（得到 {ge}）")
            except Exception as e:
                fails.append(f"G0 追蹤檔無法複製不得拋例外（{type(e).__name__}: {e}）")
    finally:
        locate_model = real_locate
    return fails


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", default=str(ROOT), help="被檢查的 git repo 根目錄（預設本 repo）")
    ap.add_argument("--threat-model", help="威脅模型檔（優先於目標的 vibesec.yaml 與 docs/threat-model.yaml）")
    ap.add_argument("--out-dir", default="reports/raw/G0", help="g0-findings.json 的輸出目錄")
    ap.add_argument("--gate", default="reports/gates/G0.json", help="G0 gate JSON 輸出路徑")
    a = ap.parse_args(argv)
    target = pathlib.Path(a.target).expanduser()
    g = check(target, pathlib.Path(a.out_dir), pathlib.Path(a.threat_model).expanduser() if a.threat_model else None)
    pathlib.Path(a.gate).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.gate).write_text(json.dumps(g, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"G0 {g['status']}（{printable(str(target.resolve()))}）：blocking={g['findings_count']['blocking']}"
          + (f"；{g['status_reason']}" if g["status_reason"] else ""))
    return {"pass": 0, "fail": 1}.get(g["status"], 2)


if __name__ == "__main__":
    sys.exit(main())
