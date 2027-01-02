#!/usr/bin/env python3
"""VibeSec G4 LLM 審查紀錄工具：驗證 reviews/g4/<commit>.yaml，並把它與 CI 的靜態結果合成 G4 閘門狀態（docs/05、docs/09）。

子命令：
  check <record.yaml> [--head <sha>] [--no-git]       驗證紀錄（schema + 規則），並報告對 head 是否仍有效
  gate  --static reports/g4-gate.json --head <sha>    找出對 head 有效的紀錄，推導 G4 狀態並寫回 gate JSON 與 PR 留言
        [--out reports/g4-gate.json] [--comment reports/g4-comment.md] [--findings-out reports/g4-llm-findings.json]
                                                      --findings-out：有效狀態的審查發現（findings_out），給報告彙整讀（#318）
  external-trust --base <sha> --head <sha> --pr-author <login> --reviews <reviews.json>
                                                      本 PR 新增／修改的 reviews/g4/external/*.yaml 不能自證：
                                                      recorded_by 須是在目前 head 上 approve 的非作者（CI 用）
  selftest                                            內建規則自我測試（validate.py 會呼叫）

紀錄來源：harness 寫 reports/g4-review.yaml（reports/ 不入版控），人工複製為 reviews/g4/<commit>.yaml 提交；
reviews/ 由 CODEOWNERS 審核。此工具不呼叫任何模型、不裁決、不改嚴重度／tier，只讀紀錄並推導狀態。

狀態推導（docs/05「阻擋政策」；incomplete ≠ pass，AGENTS.md #2）：
  靜態 blocking，或 LLM 審查發現屬 blocking 且經人工裁決 confirm            → fail
  否則任一發現 requires_human 且沒有有效裁決（rulings/；defer 過了 next_review_by 就不再有效，理由寫明已過期，#586）、有待裁決的 blocking 發現，
      或審查紀錄未獲信任（紀錄或裁決由本 PR 引入卻未經非作者 approve）                → pending
      （紀錄未獲信任時 VS-G4-LLM-REVIEW 的 coverage 同時降為 pending＝待併入；最終判定 gate_verdict.finalize
       視同未實測 → 阻擋判定與 summary 看到的是 incomplete，#518、docs/05「信任上限」）
  （待裁決的 blocking 發現計入 findings_count：enforce 下阻擋判定依計數擋，直到人工裁決；GLOSSARY.md）
  否則無紀錄／紀錄過期／family < min／必要角色缺席／coverage 有 pending、untested → incomplete
  family 只算「實際執行、provider 啟用中、紀錄的 model 符合該 family 樣式」的（counted_family，#573）：停用的 provider、
      沒有 model 或 model 屬於別家的 provider（含 claude-code-subagent）不計入；地端／內網 provider 以 model 的 family 為準。
      高風險發現的意見來自不足 min 個可核對的 family → 該發現交人工裁決（requires_human）
  否則                                                                         → pass
「有效」= 依計入呼叫紀錄的受審範圍聯集（#361，拿掉祖先條件）：(1) 範圍內每個路徑在 head 的 git blob ID 皆與呼叫紀錄相同
（刪除也算變更）；(2) PR 變更的檔案（base...head，reviews/g4/ 與 rulings/ 除外）都在受審範圍聯集內（gate 沒有 --base
不得把涵蓋當成通過；check 沒有 --base 只查第 1 條並註明未檢查涵蓋）。
退出碼：check 0 通過、1 違規；gate 1（受信任政策的 mode 是 enforce，且閘門 fail 或有 blocking 計數——含待裁決的 blocking 發現，
與阻擋判定相同）、其餘 0；兩者 2 = 工具缺席（不放行）。
"""
from __future__ import annotations
import argparse, copy, json, os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# 判定邏輯與設定（schema、vibesec.yaml、providers、catalogs、ruling.py）取自本腳本所在的樹；
# 受審資料（reviews/g4/、rulings/、git 歷史）取自 VIBESEC_PROJECT_ROOT。CI 以 base 分支的腳本跑 PR head 的資料，
# 讓 PR 不能改寫決定自己結果的程式（第四次 harness 審查 N3）。未設定時兩者相同（本機、harness）。
PROJECT = pathlib.Path(os.environ.get("VIBESEC_PROJECT_ROOT") or ROOT).resolve()
SCHEMA = ROOT / "schemas/g4-review.schema.json"
REVIEWS_DIR = PROJECT / "reviews/g4"
# 審查紀錄與其裁決之外的任何變更都讓紀錄過期（審的不是現在的程式碼）
FRESH_PREFIXES = ("reviews/g4/", "rulings/")
# Claude Code 內的 reviewer sub-agent（SKILL.md 步驟 2）不在 providers.yaml。宣告的 family 是 anthropic，但這只是標籤：
# sub-agent 是 model: inherit，Claude Code 指向相容端點時跑的是別家的模型。所以它和其他 provider 一樣，
# 紀錄裡的 model 要符合 anthropic 的樣式才計入 family（counted_family，#573）；沒有 model → 不計入
PROVIDER_ALIASES = {"claude-code-subagent": "anthropic"}
# sub-agent 的內容送到 Anthropic 雲端：資料分級比照 providers.yaml 的 anthropic-cloud（SKILL.md 步驟 4）
ALIAS_DATA_CLASSES = {"claude-code-subagent": ["public", "internal"]}
GRADE = {"E0": 0, "E1": 1, "E2": 2, "E3": 3}

try:
    import yaml
    from jsonschema import Draft202012Validator
except ImportError as e:  # incomplete ≠ pass
    print(f"工具缺席：{e.name}；無法驗證審查紀錄，視為未通過", file=sys.stderr)
    sys.exit(2)

sys.path.insert(0, str(ROOT / "scripts"))
import ruling as ruling_tool  # noqa: E402  人工裁決的規則（rulings/）與本工具共用同一份檢查
import gate_result  # noqa: E402  G4 組裝經 GateRun（#213）：外層欄位、tool 列、時間戳與判定只有一份寫法
from g4_static import LLM_CONTROL  # noqa: E402  LLM 審查控制 ID 的唯一來源（g4_static 不依賴 PyYAML）
# 高風險分類（blocking、Authorization 類、供應鏈發布信任類；docs/09 §5）：G4 與 #318 的彙整程式共用一份（#423）
from review_risk import high_risk_reason, rule_controls  # noqa: E402
import vibesec_providers  # noqa: E402  providers.yaml 與本機覆寫檔的讀取只有一份（#537）
import vibesec_signing  # noqa: E402  外部 provider 呼叫紀錄 OpenSSH 簽章驗證（#321、ADR 0007）

ALLOWED_SIGNERS = ROOT / vibesec_signing.ALLOWED_SIGNERS_REL


def _yaml(p: pathlib.Path) -> dict:
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def load_cfg(root: pathlib.Path = ROOT) -> dict:
    vb = _yaml(root / "vibesec.yaml")
    g4 = ((vb.get("gates") or {}).get("g4_access_control_review") or {})
    pv = vibesec_providers.load_config(root)["providers"]   # 含本機覆寫檔（#537）：family 與 review_provider 記下的一致
    families = {name: (meta or {}).get("family") for name, meta in pv.items()}
    families.update(PROVIDER_ALIASES)
    classes = {name: list((meta or {}).get("allowed_data_classes") or []) for name, meta in pv.items()}
    classes.update(ALIAS_DATA_CLASSES)
    review = vb.get("review") or {}
    config = vibesec_providers.load_config(root)
    # 啟用與否取自 root 的設定（含本機覆寫檔）：CI 讀受信任樹，那裡沒有覆寫檔，內網 provider 是 enabled: false（#573）。
    # sub-agent 不在 providers.yaml、沒有開關，視為啟用；它是否計入只看 model
    enabled = {name: (meta or {}).get("enabled") is True for name, meta in pv.items()}
    enabled.update({name: True for name in PROVIDER_ALIASES})
    budget, budget_problem = vibesec_providers.rotation_budget(config)
    return {"roles": list(g4.get("roles") or ["architecture", "identity-authz"]),
            "min_families": int(review.get("min_families_for_high_risk", 2)),
            "max_round": 1 + int(review.get("max_cross_rounds", 2)),
            "provider_family": families, "provider_classes": classes, "rule_controls": rule_controls(),
            "provider_enabled": enabled, "model_families": config.get("model_families"),
            "local_providers": sorted((config.get("rotation") or {}).get("sensitive_data_providers") or []),
            "budget": budget, "budget_problem": budget_problem}


def counted_family(cfg: dict, provider: str, model) -> tuple[str | None, str | None]:
    """這個 provider（或它的一則意見）計入哪個 family（#573，AGENTS.md 規則 6）。回傳 (family, 說明)：
    family 是 None → 不計入，說明是原因；family 有值而說明也有值 → 計入，但標籤與模型不同（附註）。
    只比設定檔的 family 標籤時，同一個模型可以算成兩個 family，所以依序檢查：
      1. provider 在設定裡是 enabled: true（停用的 provider 不該有 state: ran 的意見）；
      2. 紀錄有 model，而且恰好符合一個 family 的樣式（config/providers.yaml 的 model_families）；
      3. model 的 family 等於 provider 宣告的 family。不等時：地端／內網 provider（rotation.sensitive_data_providers）
         的 family 由載入的模型決定，以 model 的 family 計入；其餘（雲端、claude-code-subagent）不計入。
    任何一項無法確認都不計入（fail-closed）；cfg 缺這些鍵也一樣。"""
    declared = cfg["provider_family"].get(provider)
    if not (cfg.get("provider_enabled") or {}).get(provider, False):
        return None, "在 config/providers.yaml 是 enabled: false（本機覆寫檔不在受信任樹）"
    if not isinstance(model, str) or not model.strip():
        return None, "紀錄沒有 model，無法核對 family"
    actual = vibesec_providers.model_family({"model_families": cfg.get("model_families")}, model)
    if actual is None:
        return None, f"model {model!r} 不符任何一個 family 的樣式，或同時符合多個（config/providers.yaml 的 model_families）"
    if actual == declared:
        return actual, None
    if provider in (cfg.get("local_providers") or ()):
        return actual, f"宣告的 family 是 {declared}，紀錄的 model {model!r} 屬於 {actual}：地端 provider 以載入的模型為準，計為 {actual}"
    return None, f"宣告的 family 是 {declared}，紀錄的 model {model!r} 卻屬於 {actual}"


known_controls = gate_result.known_controls   # config/catalogs/ 內的控制 ID；讀取程式搬到 gate_result（#185）


def symlink_in(root: pathlib.Path, rel: str) -> str | None:
    """rel（相對 root）路徑上第一個是 symlink 的元件；沒有 → None。
    審查紀錄與裁決不經 symlink 讀取（#601）：連結的目標可以放在 CODEOWNERS 沒涵蓋、也不在「本 PR 修改」判斷範圍的路徑，
    改目標就等於改紀錄。本 repo 其他讀取受驗內容的地方同樣不跟隨 symlink（g4_mcp、g0_threat_model、g4_access）。"""
    cur = root
    for part in pathlib.PurePosixPath(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return cur.relative_to(root).as_posix()
    return None


def _load_ruling(ref: str) -> dict | None:
    p = PROJECT / ref
    return _yaml(p) if p.is_file() and not symlink_in(PROJECT, ref) else None


def _load_call_record(ref: str) -> dict | None:
    """讀取呼叫紀錄 JSON（不跟隨 symlink、拒絕路徑穿越；#321）。"""
    if not isinstance(ref, str) or not ref.strip():
        return None
    rel = ref.lstrip("./")
    parts = pathlib.PurePosixPath(rel).parts
    if not parts or pathlib.PurePosixPath(rel).is_absolute() or ".." in parts:
        return None
    if symlink_in(PROJECT, rel):
        return None
    p = PROJECT / rel
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _default_verify_call(data: bytes, signature: str) -> tuple[bool, str]:
    """以受信任樹（ROOT）的 config/review-signers 驗證呼叫紀錄簽章（#321）。"""
    return vibesec_signing.verify(data, signature, ALLOWED_SIGNERS)


def _extract_call_opinion(payload: dict, finding_id: str) -> tuple[dict | None, str | None]:
    """從呼叫紀錄的 payload.opinion 找出對應的意見物件（支援單一意見與 review-summary 的 opinions[]）。"""
    op = payload.get("opinion")
    if not isinstance(op, dict):
        return None, "呼叫紀錄沒有 opinion 物件"
    if "verdict" in op:
        return op, None
    ops = op.get("opinions")
    if isinstance(ops, list):
        matches = [x for x in ops if isinstance(x, dict) and x.get("finding_id") == finding_id]
        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            return None, f"呼叫紀錄的 opinion.opinions 有多筆 {finding_id}"
        return None, f"呼叫紀錄的 opinion.opinions 找不到 {finding_id}"
    return None, "呼叫紀錄的 opinion 格式不符（缺少 verdict 或 opinions）"


def _verify_call_envelope(raw_ref: str | None, call_records: dict[str, dict | None], verify_fn) -> tuple[dict | None, str | None]:
    """檢查 raw_ref 與呼叫紀錄簽章 → (payload, 失敗原因)。ssh-keygen 缺席時由 verify_fn 拋出 SshKeygenMissing。"""
    if not isinstance(raw_ref, str) or not raw_ref.strip():
        return None, "缺少 raw_ref（外部 provider 意見須附簽章呼叫紀錄）"
    cr = call_records.get(raw_ref)
    if not isinstance(cr, dict):
        return None, f"找不到或無法解析呼叫紀錄 {raw_ref}"
    payload, sig = cr.get("payload"), cr.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig, str):
        return None, f"呼叫紀錄 {raw_ref} 格式不符（缺少 payload 或 signature）"
    ok, why = verify_fn(vibesec_signing.canonical_bytes(payload), sig)
    if not ok:
        return None, why
    return payload, None


def _verify_provider_call(provider_row: dict, record: dict, call_records: dict[str, dict | None],
                          verify_fn) -> tuple[bool, str | None, str | None, dict[str, str]]:
    """驗證 providers[] 層級的呼叫紀錄（例如無發現時的執行證明）→ (是否有效, 失敗原因, 角色, 受審範圍檔案表)。"""
    payload, err = _verify_call_envelope(provider_row.get("raw_ref"), call_records, verify_fn)
    if err is not None:
        return False, err, None, {}
    if payload.get("state") != "ran":
        return False, f"呼叫紀錄狀態是 {payload.get('state')!r}，不是 ran", None, {}
    scope = payload.get("review_scope")
    call_commit = scope.get("commit") if isinstance(scope, dict) else None
    if call_commit != record.get("commit"):
        return False, f"呼叫紀錄的受審 commit（{str(call_commit)[:12]}）與審查紀錄（{str(record.get('commit'))[:12]}）不符", None, {}
    if payload.get("provider") != provider_row.get("provider"):
        return False, f"provider 不符（紀錄 {provider_row.get('provider')!r}，呼叫紀錄 {payload.get('provider')!r}）", None, {}
    if payload.get("family") != provider_row.get("family"):
        return False, f"family 不符（紀錄 {provider_row.get('family')!r}，呼叫紀錄 {payload.get('family')!r}）", None, {}
    if payload.get("data_class") != record.get("data_class"):
        return False, "呼叫紀錄的 data_class 不符", None, {}
    if payload.get("model") != provider_row.get("model"):
        return False, f"model 不符（紀錄 {provider_row.get('model')!r}，呼叫紀錄 {payload.get('model')!r}）", None, {}
    files = scope.get("files") if isinstance(scope, dict) and isinstance(scope.get("files"), dict) else {}
    return True, None, payload.get("role"), {str(k): str(v) for k, v in files.items() if isinstance(k, str) and isinstance(v, str)}


def count_opinions(record: dict, call_records: dict[str, dict | None], verify_fn,
                   *, external_providers: set[str] | frozenset[str] | None = None) -> list[dict]:
    """純函式（不碰 git 與檔案系統，#321）：逐筆判斷審查紀錄的每則意見是否計入 family 數與角色覆蓋。
    claude-code-subagent（不在 external_providers）免附呼叫紀錄；providers.yaml 內的 provider 須全部符合：
      1. raw_ref 指向可解析且簽章通過 verify_fn 的呼叫紀錄；
      2. 呼叫紀錄 state 為 ran，且 review_scope.commit == record["commit"]；
      3. 第 1 輪意見的 peer_opinions_included 必須為 False；
      4. provider、family、實際回應 model、prompt_version、role、round、verdict、rationale（逐字）全部一致。
    任一條不成立 → counted=False、reason 寫明原因（不視為整份紀錄違規）。"""
    provider_models = {p["provider"]: p.get("model") for p in (record.get("providers") or []) if isinstance(p, dict)}
    is_external = (lambda prov: prov in external_providers) if external_providers is not None \
        else (lambda prov: prov not in PROVIDER_ALIASES)
    out: list[dict] = []
    for f in record.get("findings") or []:
        fid = f.get("id")
        for idx, op in enumerate(f.get("opinions") or []):
            prov = op.get("provider")
            entry = {"finding_id": fid, "index": idx, "role": op.get("role"), "provider": prov,
                     "family": op.get("family"), "round": op.get("round"), "raw_ref": op.get("raw_ref"),
                     "counted": False, "reason": None}
            if not is_external(prov):
                entry["counted"] = True
                out.append(entry)
                continue
            payload, err = _verify_call_envelope(op.get("raw_ref"), call_records, verify_fn)
            if err is not None:
                entry["reason"] = err; out.append(entry); continue
            if payload.get("state") != "ran":
                entry["reason"] = f"呼叫紀錄狀態是 {payload.get('state')!r}，不是 ran"
                out.append(entry); continue
            scope = payload.get("review_scope")
            call_commit = scope.get("commit") if isinstance(scope, dict) else None
            if call_commit != record.get("commit"):
                entry["reason"] = (f"呼叫紀錄的受審 commit（{str(call_commit)[:12]}）與審查紀錄"
                                   f"（{str(record.get('commit'))[:12]}）不符")
                out.append(entry); continue
            if op.get("round") == 1 and payload.get("peer_opinions_included") is not False:
                entry["reason"] = "第 1 輪意見的呼叫紀錄 peer_opinions_included 不是 false（第一輪不得夾帶其他模型意見）"
                out.append(entry); continue
            eff_model = op.get("model") if op.get("model") is not None else provider_models.get(prov)
            mismatch = None
            for field, rec_val, call_val in (
                ("provider", prov, payload.get("provider")),
                ("data_class", record.get("data_class"), payload.get("data_class")),
                ("family", op.get("family"), payload.get("family")),
                ("model", eff_model, payload.get("model")),
                ("prompt_version", op.get("prompt_version"), payload.get("prompt_version")),
                ("role", op.get("role"), payload.get("role")),
                ("round", op.get("round"), payload.get("round")),
            ):
                if rec_val != call_val:
                    mismatch = f"{field} 不符（意見 {rec_val!r}，呼叫紀錄 {call_val!r}）"
                    break
            if mismatch is not None:
                entry["reason"] = mismatch; out.append(entry); continue
            call_op, op_err = _extract_call_opinion(payload, fid)
            if op_err is not None:
                entry["reason"] = op_err; out.append(entry); continue
            if op.get("verdict") != call_op.get("verdict"):
                entry["reason"] = f"verdict 不符（意見 {op.get('verdict')!r}，呼叫紀錄 {call_op.get('verdict')!r}）"
                out.append(entry); continue
            if op.get("rationale") != call_op.get("rationale"):
                entry["reason"] = "rationale 與呼叫紀錄不完全一致（須逐字相同）"
                out.append(entry); continue
            entry["counted"] = True
            out.append(entry)
    return out


# ------------------------------------------------------------------ 規則
def evaluate(record: dict, cfg: dict, controls: set[str] | None = None, path: pathlib.Path | None = None,
             ruling_loader=_load_ruling, policy_load: tuple | None = None, now=None,
             call_records: dict[str, dict | None] | None = None, call_record_loader=_load_call_record,
             verify_call=None, require_independent=False) -> dict:
    """純邏輯（不碰 git）。回傳 {"errors": [...], "incomplete": [...], "findings": [有效狀態], "families": n, "family_notes": [...], "opinion_counts": [...]}。
    errors = 紀錄本身自相矛盾或違規（不得採用）；incomplete = 誠實的缺口（紀錄可採用，但閘門不能 pass）。
    families = 實際執行、而且可核對的 family 數（counted_family，#573；外部 provider 另須通過簽章呼叫紀錄驗證，#321）；
    family_notes = 哪些 provider／意見沒有計入與原因。
    policy_load：vibesec_policy.load_policy 的結果；逐一評估多份紀錄的進入點建立一次傳入，沒給 → 這裡載入。
    now：現在（預設 ruling._utcnow()）：裁決的 decided_at 不得在未來、defer 過了 next_review_by 就失效（#586）；測試注入固定值。
    call_records / call_record_loader / verify_call：外部 provider 呼叫紀錄的載入與驗簽介面（#321）；
    預設從 PROJECT 讀取呼叫紀錄並以受信任樹（ROOT）的 config/review-signers 驗證。"""
    v = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")), format_checker=Draft202012Validator.FORMAT_CHECKER)
    errors = [f"schema：{e.message} @ {'/'.join(map(str, e.path)) or '(root)'}" for e in sorted(v.iter_errors(record), key=str)]
    if errors:
        return {"errors": errors, "incomplete": [], "coverage_gaps": [], "findings": [], "families": 0, "family_notes": [], "opinion_counts": [], "scope_union": {}}
    incomplete: list[str] = []
    # 審查預算事後核對（#435）：總呼叫數（含 sub-agent 與外部 provider）或單一發現呼叫數超過 config/providers.yaml 的
    # rotation.budget，或設定缺漏 → 閘門 incomplete（剩餘未裁決高風險發現維持 pending，不得放行）
    budget = cfg.get("budget")
    if budget is None:
        incomplete.append(f"無法確認多模型審查預算：{cfg.get('budget_problem') or 'config/providers.yaml 缺少 rotation.budget'}（AGENTS.md 規則 2）")
    else:
        all_findings = record.get("findings") or []
        total_calls = sum(len(f.get("opinions") or []) for f in all_findings)
        if total_calls > budget["max_calls_per_run"]:
            incomplete.append(f"review budget exhausted：審查紀錄共 {total_calls} 次呼叫超過上限 max_calls_per_run={budget['max_calls_per_run']}（剩餘高風險發現須維持 pending）")
        for f in all_findings:
            f_calls = len(f.get("opinions") or [])
            if f_calls > budget["max_calls_per_finding"]:
                incomplete.append(f"review budget exhausted：發現 {f.get('id')} 共 {f_calls} 次呼叫超過上限 max_calls_per_finding={budget['max_calls_per_finding']}")
    # reviews/g4/<commit>.yaml（本 repo）與 reviews/g4/external/<commit>.yaml（外部專案）都以審查的 commit 命名
    if path is not None and path.parent.name in ("g4", "external") and path.stem != record["commit"]:
        errors.append(f"檔名 {path.name} 與 commit {record['commit']} 不一致（必須是 {path.parent.name}/<commit>.yaml）")

    # 外部 provider 呼叫紀錄驗證（#321）：只針對 config/providers.yaml 內的 provider（claude-code-subagent 免附）
    pf = cfg["provider_family"]
    external_providers = {name for name in pf if name not in PROVIDER_ALIASES}
    vf = verify_call if verify_call is not None else _default_verify_call
    if call_records is None:
        refs = {p.get("raw_ref") for p in record["providers"] if isinstance(p.get("raw_ref"), str) and p.get("raw_ref").strip()}
        for f in record["findings"]:
            for o in f["opinions"]:
                if isinstance(o.get("raw_ref"), str) and o.get("raw_ref").strip():
                    refs.add(o["raw_ref"])
        loaded_calls: dict[str, dict | None] = {ref: call_record_loader(ref) for ref in sorted(refs)}
    else:
        loaded_calls = call_records

    ssh_missing: str | None = None
    op_counts: list[dict] = []
    try:
        op_counts = count_opinions(record, loaded_calls, vf, external_providers=external_providers)
    except vibesec_signing.SshKeygenMissing as e:
        ssh_missing = str(e)
        incomplete.append(f"工具缺席：{ssh_missing}")
        op_counts = [
            {"finding_id": f["id"], "index": idx, "role": o["role"], "provider": o["provider"],
             "family": o["family"], "round": o["round"], "raw_ref": o.get("raw_ref"),
             "counted": o["provider"] not in external_providers,
             "reason": (f"工具缺席：{ssh_missing}" if o["provider"] in external_providers else None)}
            for f in record["findings"] for idx, o in enumerate(f["opinions"])
        ]

    counted_op_set = {(c["finding_id"], c["index"]) for c in op_counts if c["counted"]}
    counted_providers_from_ops = {c["provider"] for c in op_counts if c["counted"]}
    uncounted_ops_by_provider: dict[str, list[dict]] = {}
    scope_union: dict[str, str] = {}   # 所有計入呼叫紀錄的受審範圍聯集 {path: git blob ID}（#361）

    def _merge_scope(files: dict) -> None:
        if not isinstance(files, dict):
            return
        for spath, sblob in files.items():
            if not isinstance(spath, str) or not isinstance(sblob, str):
                continue
            prev = scope_union.get(spath)
            if prev is not None and prev != sblob:
                errors.append(f"受審範圍衝突：路徑 {spath} 在不同呼叫紀錄的 blob ID 不一致（{prev[:12]} vs {sblob[:12]}）")
            else:
                scope_union[spath] = sblob

    verified_refs = []
    for c in op_counts:
        if c["counted"] and c["provider"] in external_providers and c.get("raw_ref"):
            verified_refs.append((c["provider"], c["raw_ref"]))
            cr = loaded_calls.get(c["raw_ref"])
            sc = ((cr or {}).get("payload") or {}).get("review_scope") if isinstance(cr, dict) else None
            if isinstance(sc, dict):
                _merge_scope(sc.get("files") or {})
        elif not c["counted"]:
            uncounted_ops_by_provider.setdefault(c["provider"], []).append(c)
    verified_provider_roles: set[str] = set()

    # providers：名稱與 family 必須與 providers.yaml 一致（避免「兩個 family」是寫出來的）
    ran: set[str] = set()
    family_notes: list[str] = []
    counted: dict[str, str] = {}   # state: ran 而且可核對的 provider → 計入的 family（#573、#321）
    uncounted: list[str] = []
    for p in record["providers"]:
        fam = pf.get(p["provider"])
        if fam is None:
            errors.append(f"provider {p['provider']!r} 不在 config/providers.yaml（也不是 claude-code-subagent）")
        elif fam != p["family"]:
            errors.append(f"provider {p['provider']} 的 family 應為 {fam}，紀錄寫 {p['family']}")
        if p["state"] == "ran":
            ran.add(p["provider"])
            allowed = cfg["provider_classes"].get(p["provider"])
            if allowed is not None and record["data_class"] not in allowed:   # 規則 7：審查內容不得送到不收該分級的 provider
                errors.append(f"provider {p['provider']} 只收 {allowed}，卻收到 data_class={record['data_class']} 的審查內容（不得外傳）")
            if fam is not None:
                family, why = counted_family(cfg, p["provider"], p.get("model"))
                if family is None:
                    uncounted.append(f"{p['provider']}（{why}）")
                elif p["provider"] in external_providers:
                    if ssh_missing is not None:
                        uncounted.append(f"{p['provider']}（工具缺席：{ssh_missing}）")
                    elif p["provider"] in counted_providers_from_ops:
                        counted[p["provider"]] = family
                        family_notes += [f"provider {p['provider']}：{why}"] if why else []
                    elif p.get("raw_ref"):
                        try:
                            ok_p, why_p, role_p, files_p = _verify_provider_call(p, record, loaded_calls, vf)
                        except vibesec_signing.SshKeygenMissing as e:
                            ssh_missing = str(e)
                            incomplete.append(f"工具缺席：{ssh_missing}")
                            ok_p, why_p, role_p, files_p = False, f"工具缺席：{ssh_missing}", None, {}
                        if ok_p:
                            counted[p["provider"]] = family
                            if role_p:
                                verified_provider_roles.add(role_p)
                            verified_refs.append((p["provider"], p["raw_ref"]))
                            _merge_scope(files_p)
                            family_notes += [f"provider {p['provider']}：{why}"] if why else []
                        else:
                            uncounted.append(f"{p['provider']}（{why_p}）")
                    elif p["provider"] in uncounted_ops_by_provider:
                        for u in uncounted_ops_by_provider[p["provider"]]:
                            uncounted.append(f"{u['finding_id']} 第 {u['round']} 輪 {u['role']}／{u['provider']}（{u['reason']}）")
                    else:
                        uncounted.append(f"{p['provider']}（缺少 raw_ref：外部 provider 須附簽章呼叫紀錄）")
                else:
                    counted[p["provider"]] = family
                    family_notes += [f"provider {p['provider']}：{why}"] if why else []
    # 已計入 family 的 provider 若仍有個別不計入的意見，也寫進 family_notes 讓讀者看得到
    for prov, ulist in uncounted_ops_by_provider.items():
        if prov in counted:
            for u in ulist:
                family_notes.append(f"不計入的意見：{u['finding_id']} 第 {u['round']} 輪 {u['role']}／{u['provider']}（{u['reason']}）")
    if require_independent:
        first_refs = set()
        independent = set()
        for name, ref in verified_refs:
            payload = loaded_calls[ref]["payload"]
            if (name in counted and independent_call(payload, scope_union)
                    and counted_family(cfg, name, payload.get("model"))[0] == counted[name]):
                independent.add(name)
                first_refs.add((name, ref))
        for name in counted.keys() - independent:
            del counted[name]
            reason = f"{name} 缺少同一完整範圍且未交換意見的首輪簽章紀錄"
            incomplete.append(reason)
            for opinion in op_counts:
                if opinion["provider"] == name and opinion["counted"]:
                    opinion.update(counted=False, reason=reason)
                    counted_op_set.discard((opinion["finding_id"], opinion["index"]))
    families = set(counted.values())
    if len(families) < cfg["min_families"]:
        incomplete.append(f"只有 {len(families)} 個 family 實際執行（需 ≥ {cfg['min_families']}）："
                          + "、".join(f"{p['provider']}={p['state']}" for p in record["providers"])
                          + ("；不計入：" + "、".join(uncounted) if uncounted else ""))
    else:   # family 夠了也要看得到誰沒被計入（不夠時已寫在上面的缺口裡）
        family_notes += [f"不計入 family 的 provider：{u}" for u in uncounted]
    if not str(record["recorded_by"].get("handle") or "").strip():
        incomplete.append("recorded_by.handle 未填：紀錄尚未經人確認（harness 產出時留空，由複製提交的人填寫）")
    missing_roles = [r for r in cfg["roles"] if r not in record["roles"]]
    if missing_roles:
        incomplete.append("必要角色缺席：" + "、".join(missing_roles))
    # 角色覆蓋（#321）：有不計入的意見時，若某個必要角色在 findings 中出現卻沒有任何計入的意見（也沒有有效的 provider 呼叫紀錄），記為未完成
    if any(not c["counted"] for c in op_counts):
        roles_in_findings = {c["role"] for c in op_counts}
        counted_roles = {c["role"] for c in op_counts if c["counted"]} | verified_provider_roles
        for r in cfg["roles"]:
            if r in roles_in_findings and r not in counted_roles:
                incomplete.append(f"角色 {r} 沒有計入的意見（外部意見呼叫紀錄未通過驗證）")

    cov = {c["control_id"]: c for c in record["coverage"]}
    if LLM_CONTROL not in cov:
        errors.append(f"coverage 缺 {LLM_CONTROL}")
    if controls:
        for cid in cov:
            if cid not in controls:
                errors.append(f"coverage control_id {cid} 不在 config/catalogs/")
    coverage_gaps = []   # 結構化的 coverage 缺口（#213）：組裝依 state 決定經 coverage 還是未完成原因表達；incomplete 照舊列出（check 子指令）
    for cid, c in cov.items():
        if c["state"] in ("pending", "untested"):
            text = f"coverage {cid}: {c['state']}" + (f"（{c['reason']}）" if c.get("reason") else "")
            incomplete.append(text)
            coverage_gaps.append({"control_id": cid, "state": c["state"], "reason": c.get("reason"), "text": text})

    # findings：意見只能來自實際執行的 provider；分歧／少數意見／family 不足必須 requires_human；結論只能來自人工裁決
    effective = []
    # tier 只來自本工具樹（ROOT，受信任）的 blocking-policy.yaml＋risk_tier；紀錄（作者可寫）只能更嚴、不能降級
    from vibesec_policy import load_policy
    policy, problem = policy_load if policy_load is not None else load_policy(ROOT)
    if problem:   # 政策讀不到 → 記未完成原因、不產出任何發現（不以 blocking 照樣判定）→ 閘門 incomplete
        incomplete.append(problem)
    if cfg.get("rule_controls") is None and record["findings"]:   # 高風險判斷從嚴，但缺口要看得到（#407）
        incomplete.append("cwe-map（config/catalogs/cwe-map.yaml）讀不到或格式不符：無法判斷控制類別，所有發現從嚴視為高風險")
    for f in record["findings"]:
        fid = f["id"]
        # 政策讀不到：紀錄的違規檢查照樣執行（external-trust 只看 errors），以較嚴的 blocking 驗證（requires_human 等）
        pol_tier = policy.tier(f["rule_id"]) if policy else "blocking"
        tier = "blocking" if "blocking" in (pol_tier, f["policy_tier"]) else "advisory"
        if policy and f["policy_tier"] != tier:
            incomplete.append(f"{fid}: 紀錄宣告 policy_tier={f['policy_tier']}，但 {f['rule_id']} 依阻擋政策（risk_tier "
                              f"{policy.risk_tier}）為 {tier}；以政策為準，紀錄不得降級（請修正紀錄）")
        for o in f["opinions"]:
            if o["provider"] not in ran:
                errors.append(f"{fid}: 意見來自未執行的 provider {o['provider']}")
            fam = pf.get(o["provider"])
            if fam is not None and fam != o["family"]:
                errors.append(f"{fid}: 意見的 provider {o['provider']} family 應為 {fam}")
        # 每個（角色, provider）取它自己最後一輪的意見：第 1 輪 refute、第 2 輪缺席（逾時）者，refute 仍算數；
        # 只看全域最後一輪會讓缺席者的少數意見消失（規則 6「保留少數意見、不多數決」）
        latest: dict[tuple[str, str], dict] = {}
        for o in f["opinions"]:
            k = (o["role"], o["provider"])
            if k not in latest or o["round"] >= latest[k]["round"]:
                latest[k] = o
            if o["round"] > cfg["max_round"]:
                errors.append(f"{fid}: 第 {o['round']} 輪超過上限（第 1 輪獨立 + 最多 {cfg['max_round'] - 1} 輪交叉，vibesec.yaml review.max_cross_rounds）")
        # 輪次結構（規則 6：第一輪獨立、之後最多兩輪交叉）：以前只檢查 round ≤ 上限，一份只有第 3 輪意見的紀錄也能通過，
        # 等於沒有獨立的第一輪。每個（角色, provider）都要有第 1 輪；第 N 輪（N ≥ 2）之前必須有第 N−1 輪（不能跳輪）；
        # 同一（角色, provider）同一輪只能有一筆（否則「自己最後一輪」不明確）
        by_key: dict[tuple[str, str], list[int]] = {}
        for o in f["opinions"]:
            by_key.setdefault((o["role"], o["provider"]), []).append(o["round"])
        for (role, prov), rounds in sorted(by_key.items()):
            if 1 not in rounds:
                errors.append(f"{fid}: {role}／{prov} 沒有第 1 輪獨立意見（第 {min(rounds)} 輪起才出現；規則 6：第一輪須獨立審查）")
            dup = sorted({r for r in rounds if rounds.count(r) > 1})
            if dup:
                errors.append(f"{fid}: {role}／{prov} 在第 {'、'.join(map(str, dup))} 輪有多筆意見（每輪只能一筆）")
        present = {o["round"] for o in f["opinions"]}
        for r in sorted(present):
            if r > 1 and r - 1 not in present:
                errors.append(f"{fid}: 有第 {r} 輪意見但沒有第 {r - 1} 輪（交叉輪須依序進行，不能跳輪）")
        verdicts = {o["verdict"] for o in latest.values()}
        op_families = {o["family"] for o in f["opinions"]}
        # 可核對的 family（#573、#321）：意見本身須通過呼叫紀錄計入驗證、provider 要計入，意見自己記了 model 時也要屬於同一個 family
        op_verified = set()
        for idx, o in enumerate(f["opinions"]):
            if (fid, idx) not in counted_op_set:
                continue
            if require_independent and (o["round"] != 1 or (o["provider"], o.get("raw_ref")) not in first_refs):
                continue
            family = counted.get(o["provider"])
            if family is not None and o.get("model") and counted_family(cfg, o["provider"], o["model"])[0] != family:
                family = None
            if family is not None:
                op_verified.add(family)
        divergent = len(verdicts) > 1 or "uncertain" in verdicts
        has_minority = any(o.get("minority") for o in f["opinions"])
        risk = high_risk_reason(f["rule_id"], tier, cfg.get("rule_controls"))
        few_families = risk is not None and len(op_families) < cfg["min_families"]
        # 標籤上夠、可核對的不夠：紀錄不算違規（產生紀錄的環境可能有本機覆寫檔），但這筆發現要交人工裁決
        few_verified = risk is not None and len(op_verified) < cfg["min_families"]
        if require_independent and few_verified:
            incomplete.append(f"{fid} 缺少不同 family 的完整獨立首輪意見")
        if few_verified and not few_families:
            family_notes.append(f"{fid}: 高風險（{risk}）的意見只來自 {len(op_verified)} 個可核對的 family"
                                f"（需 ≥ {cfg['min_families']}，標籤上有 {len(op_families)} 個）→ 交人工裁決")
        needs_human = divergent or has_minority or few_families or few_verified
        # 紀錄與意見不一致（#500）：最後一輪的判斷分成兩種以上，卻沒有任何意見標 minority。標記只是紀錄
        # （裁決要回應哪些意見由 ruling.dissent_of 推導），但它與意見對不上，代表紀錄是手改或產生錯誤
        if len(verdicts - {"uncertain"}) > 1 and not has_minority:
            errors.append(f"{fid}: 各（角色, provider）最終的判斷分歧（{'、'.join(sorted(verdicts))}），卻沒有任何意見標 minority"
                          "（紀錄與意見不一致；保留少數意見，AGENTS.md 規則 6）")
        ruling = None
        if f.get("ruling_ref"):
            ruling = ruling_loader(f["ruling_ref"])
            if ruling is None:
                errors.append(f"{fid}: ruling_ref {f['ruling_ref']} 不存在")
            else:
                if ruling.get("finding_id") != fid:
                    errors.append(f"{fid}: {f['ruling_ref']} 的 finding_id 不是本發現")
                # 裁決綁定規則與受審 commit（#572）：只比 finding_id 時，新的紀錄沿用一個已合併的 refute 裁決的 ID，
                # 就能把無關的 blocking 發現變成 refuted。以「裁決」開頭，下面據此不採用這份裁決
                if ruling.get("commit") != record["commit"]:
                    errors.append(f"{fid}: 裁決 {f['ruling_ref']} 的 commit 是 {str(ruling.get('commit'))[:12]}，審查紀錄是 "
                                  f"{record['commit'][:12]}（裁決不得沿用到另一個 commit 的審查紀錄）")
                synthetic = {"id": fid, "rule_id": f["rule_id"],   # rule_id 由 ruling.check 核對（G5／G6 的 findings.json 也走它）
                             "review": {"requires_human": True, "opinions": f["opinions"]}}
                for e in ruling_tool.check(ruling, synthetic, now=now):
                    errors.append(f"{fid}: 裁決 {f['ruling_ref']} 違規：{e}")
        if ruling is None:
            if (divergent or has_minority or few_families) and not f["requires_human"]:
                errors.append(f"{fid}: 意見分歧／少數意見／family 不足，requires_human 必須為 true（不多數決）"
                              + (f"；高風險：{risk}，需 ≥ {cfg['min_families']} 個 family（只有 {len(op_families)} 個）"
                                 if few_families else ""))
            if f["validation_status"] != "pending":
                errors.append(f"{fid}: 沒有人工裁決（ruling_ref）時 validation_status 只能是 pending；模型意見不是結論")
            if GRADE[f["evidence_grade"]] > 2:
                errors.append(f"{fid}: 只有模型意見時 evidence_grade 最高 E2（docs/09 §4）")
        # 有效狀態：裁決優先；否則照紀錄
        expired = None
        incident_confirmed = False
        if ruling is not None and not any(s.startswith(f"{fid}: 裁決") for s in errors):
            dec = ruling["decision"]
            status = {"confirm": "confirmed", "refute": "refuted", "defer": "pending"}[dec]
            req_human = dec == "defer"
            incident_confirmed = dec == "confirm" and ruling.get("incident_confirmed") is True
            # 過期的 defer（#586）：狀態和有效的 defer 一樣是 pending＋requires_human，但它不再是有效的延後，理由要寫出來。
            # 不列為紀錄違規：紀錄一旦作廢，這筆待裁決的 blocking 發現就從 findings_count 消失（變寬）
            expired = ruling_tool.defer_expired(ruling, now)
        else:
            # 沒有有效裁決、未被 refute 的 blocking 發現一律交人工（#502，docs/09 §4 第 5 點）：derive_gate 把它放進
            # pending_ruling_blocking 等裁決；以前模型一致 confirm 時 requires_human 是 false，ruling.py 拒絕受理、
            # summary 的需人工裁決節也不列，閘門在等一個沒有路可走的裁決
            status = f["validation_status"]
            req_human = f["requires_human"] or needs_human or (tier == "blocking" and status != "refuted")
        if policy:   # 政策讀不到 → 不分類：tier 只用來驗證，不產出發現
            effective.append({"id": fid, "rule_id": f["rule_id"], "title": f["title"], "policy_tier": tier,
                              "validation_status": status, "requires_human": req_human, "ruling_ref": f.get("ruling_ref"),
                              "incident_confirmed": incident_confirmed, "high_risk": risk, "ruling_expired": expired})
    return {"errors": errors, "incomplete": incomplete, "coverage_gaps": coverage_gaps, "findings": effective,
            "families": len(families), "family_notes": family_notes, "opinion_counts": op_counts,
            "scope_union": scope_union}


# ------------------------------------------------------------------ git
def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(PROJECT), *args], capture_output=True, text=True, encoding="utf-8")


def _fmt_paths(paths: list[str], limit: int = 5) -> str:
    return "、".join(paths[:limit]) + ("…" if len(paths) > limit else "")


def scope_valid(scope_union: dict[str, str], head_blobs: dict[str, str | None],
                changed_files: list[str] | set[str] | None, *, check_coverage: bool = True) -> tuple[bool, str]:
    """純函式（不碰 git，#361）：依計入呼叫紀錄的受審範圍聯集判斷審查紀錄對 head 是否有效 → (是否有效, 理由)。
    拿掉「commit 必須是 head 的祖先」條件，改檢查兩條（全部成立才有效）：
      1. 範圍沒變：scope_union 非空，且每個路徑在 head 的 git blob ID 都與呼叫紀錄相同（路徑在 head 被刪除也算變更）。
      2. 涵蓋（check_coverage=True）：PR 變更的每個檔案（base...head，排除 FRESH_PREFIXES），都在 scope_union 裡；
         changed_files 為 None（沒有傳 base）時 fail-closed，不得把涵蓋當成通過。
    check_coverage=False（僅供本機 g4_review check 未提供 --base 時使用）：只檢查第 1 條並註明沒有檢查涵蓋。"""
    if not scope_union:
        return False, "沒有計入的呼叫紀錄受審範圍，無法確認紀錄對目前 head 是否有效"
    modified: list[str] = []
    deleted: list[str] = []
    for spath, want_blob in sorted(scope_union.items()):
        got_blob = head_blobs.get(spath)
        if got_blob is None:
            deleted.append(spath)
        elif got_blob != want_blob:
            modified.append(spath)
    if modified or deleted:
        parts = []
        if modified:
            parts.append(f"內容已變更（{len(modified)} 檔：{_fmt_paths(modified)}）")
        if deleted:
            parts.append(f"已在 head 刪除（{len(deleted)} 檔：{_fmt_paths(deleted)}）")
        return False, "受審範圍內的檔案與目前 head 不符：" + "；".join(parts)
    if not check_coverage:
        return True, f"受審範圍 {len(scope_union)} 檔在 head 內容未變（沒有檢查涵蓋：未提供 --base）"
    if changed_files is None:
        return False, "沒有 PR base，無法檢查 PR 變更檔案是否都在受審範圍內（沒有檢查涵蓋）"
    uncovered = sorted(f for f in set(changed_files) if f and not f.startswith(FRESH_PREFIXES) and f not in scope_union)
    if uncovered:
        return False, f"PR 變更的檔案不在受審範圍內（{len(uncovered)} 檔：{_fmt_paths(uncovered)}）"
    return True, f"受審範圍 {len(scope_union)} 檔在 head 內容未變，且涵蓋所有 PR 變更"


def head_blobs_for(head: str, paths, repo: pathlib.Path | None = None) -> dict[str, str | None]:
    """查詢每個路徑在 head 的 git blob ID（路徑不存在或非 blob → None）。"""
    git = (lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, encoding="utf-8")) if repo else _git
    if git("cat-file", "-e", f"{head}^{{commit}}").returncode != 0:
        return {p: None for p in paths}
    out: dict[str, str | None] = {}
    for p in sorted(set(paths)):
        r = git("rev-parse", "--verify", "--quiet", f"{head}:{p}")
        out[p] = r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None
    return out


def pr_changed_files(base: str | None, head: str, repo: pathlib.Path | None = None) -> tuple[list[str] | None, str | None]:
    """計算 PR 的變更檔案清單（git diff --name-only --no-renames base...head）。沒有 base → (None, None)；失敗 → (None, 理由)。"""
    if not base:
        return None, None
    git = (lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, encoding="utf-8")) if repo else _git
    r = git("diff", "--name-only", "--no-renames", f"{base}...{head}")
    if r.returncode != 0:
        return None, f"無法計算 {base[:12]}...{head[:12]} 的變更檔案清單（fetch-depth 不足或 base 不在歷史）"
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()], None


def scope_freshness(ev: dict, head: str, base: str | None = None, *, check_coverage: bool = True,
                    repo: pathlib.Path | None = None) -> tuple[bool, str]:
    """外層 git 查詢＋純函式 scope_valid（#361）。"""
    scope_union = ev.get("scope_union") or {}
    if not scope_union:
        return scope_valid(scope_union, {}, None, check_coverage=check_coverage)
    blobs = head_blobs_for(head, scope_union.keys(), repo=repo)
    if check_coverage:
        changed, err = pr_changed_files(base, head, repo=repo)
        if err is not None:
            return False, err
    else:
        changed = None
    return scope_valid(scope_union, blobs, changed, check_coverage=check_coverage)


def freshness(commit: str, head: str) -> tuple[bool, str, int]:
    """舊版祖先＋全樹比對（保留供相容呼叫；find_record 與 check 已改用 scope_freshness，#361）。"""
    if _git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        return False, f"commit {commit[:12]} 不在本地歷史（fetch-depth 不足或紀錄指向不存在的 commit）", 10**9
    if _git("merge-base", "--is-ancestor", commit, head).returncode != 0:
        return False, f"commit {commit[:12]} 不是 {head[:12]} 的祖先", 10**9
    diff = _git("diff", "--name-only", "--no-renames", commit, head)   # 改名搬進 rulings/ 也算變更（第四次審視 S-4）
    changed = [l for l in diff.stdout.splitlines() if l.strip() and not l.startswith(FRESH_PREFIXES)]
    dist = _git("rev-list", "--count", f"{commit}..{head}")
    n = int(dist.stdout.strip() or 0) if dist.returncode == 0 else 10**9
    if changed:
        shown = "、".join(changed[:5]) + ("…" if len(changed) > 5 else "")
        return False, f"commit {commit[:12]} 之後有程式變更（{len(changed)} 檔：{shown}），審查已過期", n
    return True, f"commit {commit[:12]} 之後只動過 reviews/g4/、rulings/", n


def review_scope_problem(record: dict, base: str | None, head: str, repo: pathlib.Path | None = None) -> str | None:
    """審查紀錄的範圍有沒有涵蓋本次變更（#571）；涵蓋 → None，否則回傳理由（紀錄不採用）。
    scope: full 審的是整棵樹，不檢查。scope: diff 審的是 git diff diff_base..commit（review_packet 的兩點 diff）：
      · diff_base 必須在本地歷史、與 commit 有共同祖先，寫的必須是 SHA（不接受同名的 tag／分支），
        而且兩者的內容要有差異——diff 是空的，審查者什麼都沒看到（diff_base 等於 commit、或中間只有空 commit）。
      · 有 base（PR 的目標分支）時，diff_base 必須落在目標分支上、不早於 merge-base(base, head)：
          merge-base ≤ diff_base ≤ base
        比 merge-base 晚而且不在目標分支上（在 PR 自己的 commit 上）→ 本次變更有一段沒被審到（20 個 commit 只審最後 1 個）。
        比 merge-base 早 → 變更若把目標分支在 diff_base 之後修掉的東西改回去，兩點 diff 看不到這個還原（內容與 diff_base 相同）。
        diff_base 在目標分支上、比 merge-base 新（harness 以 --diff origin/main 執行而 main 已前進）是可以的：
        這時 diff 看不到的只有「與目標分支上的內容完全相同」的部分。
    沒有 base（本機、workflow_dispatch、外部專案的紀錄）時只能做前一項。
    repo：git 歷史所在的 repo（預設 PROJECT；外部專案傳受驗樹）。"""
    if record.get("scope") != "diff":
        return None
    git = (lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, encoding="utf-8")) if repo else _git
    commit, declared = record["commit"], record.get("diff_base")
    if not declared:
        return "scope: diff 的紀錄沒有 diff_base，無法確認審查範圍"
    r = git("rev-parse", "--verify", "--quiet", f"{declared}^{{commit}}")
    start = r.stdout.strip()
    if r.returncode != 0 or not start:
        return f"diff_base {declared[:12]} 不在本地歷史，無法確認審查範圍"
    if not start.startswith(str(declared).lower()):
        return f"diff_base {declared[:12]} 不是 commit SHA（解析成 {start[:12]}），無法確認審查範圍"
    if git("merge-base", start, commit).returncode != 0:
        return f"diff_base {start[:12]} 與 commit {commit[:12]} 沒有共同祖先"
    same = git("diff", "--quiet", start, commit, "--").returncode
    if same == 0:
        return f"diff_base {start[:12]} 與 commit {commit[:12]} 的內容相同：審查範圍是空的"
    if same != 1:
        return f"無法比較 diff_base {start[:12]} 與 commit {commit[:12]}，無法確認審查範圍"
    if not base:
        return None
    mb = git("merge-base", base, head)
    fork = mb.stdout.strip()
    if mb.returncode != 0 or not fork:
        return f"無法取得 {base[:12]} 與 {head[:12]} 的 merge-base，無法確認審查範圍"
    if git("merge-base", "--is-ancestor", start, base).returncode != 0:
        n = git("rev-list", "--count", f"{fork}..{start}")
        missed = n.stdout.strip() if n.returncode == 0 and n.stdout.strip() else "?"
        return (f"審查範圍 {start[:12]}..{commit[:12]} 沒有涵蓋本次變更：變更從 {fork[:12]} 開始，"
                f"之後的 {missed} 個 commit 不在審查範圍內")
    if git("merge-base", "--is-ancestor", fork, start).returncode != 0:
        return (f"diff_base {start[:12]} 比本次變更的起點 {fork[:12]} 早：變更若把目標分支之後修掉的內容改回去，"
                f"{start[:12]}..{commit[:12]} 的 diff 看不到。請以 {fork[:12]}（或目標分支目前的 commit）為 diff_base 重新審查")
    return None


# ------------------------------------------------------------------ 閘門
# coverage 合併時的嚴格程度（#213 決定 2）：同一個控制出現多次時取較嚴者
_STRICTNESS = {"fail": 4, "untested": 3, "pending": 2, "pass": 1, "not_applicable": 0}


def _merge_coverage(entries: list[dict]) -> list[dict]:
    """依出現順序合併同一控制的多筆 coverage：state 取較嚴者；理由是所有筆的理由依序串接、去重（較寬鬆那筆的理由也保留，
    讀者看得到每一個來源怎麼說）。schema 允許紀錄 coverage 與靜態檢查有同一個控制，或紀錄內重複；GateRun 每個控制只回報一次。"""
    states: dict[str, str] = {}
    reasons: dict[str, list[str]] = {}
    for c in entries:
        cid = c["control_id"]
        if cid not in states or _STRICTNESS[c["state"]] > _STRICTNESS[states[cid]]:
            states[cid] = c["state"]
        reasons.setdefault(cid, [])
        if c.get("reason") and c["reason"] not in reasons[cid]:
            reasons[cid].append(c["reason"])
    return [{"control_id": cid, "state": st, "reason": "；".join(reasons[cid]) or None} for cid, st in states.items()]


def derive_gate(static: dict, record: dict | None, ev: dict | None, fresh_reason: str | None, record_ref: str | None,
                trust_problems: list[str] | tuple[str, ...] = (), notes: list[str] | tuple[str, ...] = ()) -> tuple[dict, list[dict]]:
    """G4 組裝的唯一入口（#211、#213）：靜態結果＋（有效的）審查紀錄 → (G4 閘門結果, 審查發現)。
    record=None → 維持靜態結果、LLM 審查控制 pending。trust_problems：呼叫端算好的「審查紀錄未獲信任」理由（CI：紀錄或裁決
    由本 PR 引入卻未經非作者 approve；本機：外部紀錄的信任結果），當成待人工裁決交給閘門判定（以前由 apply_cap 在判定之外改寫）。
    狀態一律由 gate_verdict.verdict 判定（GateRun）；判定看的 coverage 就是輸出的 coverage。審查發現另外回傳（給 PR 留言用），
    不再塞在閘門結果的私有欄位裡。notes：呼叫端的附註（例如本機略過的 symlink），接在理由末尾、不影響狀態。
    外層欄位（mode、scope、diff_base、commit、risk_tier、started_at）取自 static；呼叫端要改寫時在 static 裡改好再傳入。"""
    trust_problems, extra_notes = list(trust_problems), list(notes)
    static_blocking = int((static.get("findings_count") or {}).get("blocking") or 0)
    static_advisory = int((static.get("findings_count") or {}).get("advisory") or 0)
    static_cov = [c for c in static.get("coverage") or [] if c.get("control_id") != LLM_CONTROL]
    tools = list(static.get("tools") or [])
    llm_advisory = 0
    confirmed_blocking: list[str] = []
    pending_ruling_blocking: list[str] = []   # 待裁決的 blocking 發現：blocking、未被 refute、尚無人工裁決
    problems: list[str] = []
    awaiting: list[str] = []
    notes: list[str] = []
    gaps: list[dict] = []
    if record is None or ev is None:
        problems.append(fresh_reason or "G4 LLM 審查（VS-G4-LLM-REVIEW）未在 CI 執行，需由 /vibesec-harness 完成並提交 reviews/g4/<commit>.yaml")
        record_cov = [{"control_id": LLM_CONTROL, "state": "pending", "reason": problems[-1]}]
    else:
        for p in record["providers"]:
            # gate-result 的 tools 沒有 refused：資料分級不允許、未送出的 provider 記為 missing（未執行），exit_code 沿用 review_provider.py 的 3
            tools.append(gate_result.tool(p["provider"], "missing" if p["state"] == "refused" else p["state"],
                                          version=p.get("model"), exit_code=3 if p["state"] == "refused" else None,
                                          output_ref=record_ref))
        record_cov = [dict(c) for c in record["coverage"]]
        human_pending = []
        for f in ev["findings"]:
            if f["validation_status"] == "refuted":
                continue
            if f["policy_tier"] == "blocking":
                if f["validation_status"] == "confirmed":
                    confirmed_blocking.append(f["id"])
                else:   # 模型一致 confirm 但無裁決（第四次審視 S-5），或交人工裁決中：都不能 pass，也不能自行 fail
                    pending_ruling_blocking.append(f["id"])
            else:
                llm_advisory += 1
            if f["requires_human"]:
                human_pending.append(f["id"])
        if confirmed_blocking:
            notes.append("LLM 審查發現經人工裁決 confirm 的 blocking：" + "、".join(confirmed_blocking))
        if human_pending:
            awaiting.append("rulings/：" + "、".join(human_pending))
        for f in ev["findings"]:
            if f.get("ruling_expired"):
                awaiting.append(f"{f['id']} 的裁決 {f['ruling_ref']}：{f['ruling_expired']}")
        gaps = ev.get("coverage_gaps") or []
        notes.append(f"審查紀錄 {record_ref}（{ev['families']} family）")
        notes.extend(ev.get("family_notes") or [])   # 哪些 provider／意見沒有計入 family 與原因（#573）
    coverage = _merge_coverage(static_cov + record_cov)
    # 紀錄 coverage 的缺口：untested 由 coverage 表達（判定看得到），pending 是「待併入」、判定看不到 → 仍以未完成原因傳入
    # （#213 決定 1：否則紀錄 pending 會讓 G4 從 incomplete 變 pass）。合併後不是 untested 的（例如被靜態的 fail 蓋過）也照舊傳入
    untested_now = {c["control_id"] for c in coverage if c["state"] == "untested"}
    via_coverage = {g["text"] for g in gaps if g["state"] == "untested" and g["control_id"] in untested_now}
    if ev is not None and record is not None:
        problems.extend(p for p in ev["incomplete"] if p not in via_coverage)   # 紀錄本身的問題

    def build(cov: list[dict], trust: list[str]) -> gate_result.GateRun:
        run = gate_result.GateRun("G4", controls=[c["control_id"] for c in cov], mode=static.get("mode"),
                                  scope=static.get("scope"), commit=static.get("commit"), diff_base=static.get("diff_base"),
                                  risk_tier=static.get("risk_tier"), started_at=static.get("started_at"))
        for t in tools:
            run.tool(t["name"], t["state"], version=t.get("version"), exit_code=t.get("exit_code"), output_ref=t.get("output_ref"),
                     duration_seconds=t.get("duration_seconds"))
        for c in cov:
            run.cover(c["control_id"], c["state"], c["reason"])
        # 只有經人工裁決 confirm 的 LLM blocking 才讓閘門 fail；待裁決的 blocking 計入 findings_count、列為待人工裁決
        run.count(blocking=static_blocking + len(confirmed_blocking), advisory=static_advisory + llm_advisory)
        for p in problems:
            run.problem(p)
        for a in awaiting:
            run.awaiting_human(a)
        run.awaiting_blocking(pending_ruling_blocking)
        for t in trust:
            run.awaiting_human(f"審查紀錄未獲信任：{t}")
        for n in notes + extra_notes:
            run.note(n)
        return run

    # 信任問題：不算它們時本來會 pass，才把 LLM 審查控制的 coverage 降為 pending（#213 決定 3：維持 apply_cap 原本的行為）。
    # 判定規則只有 GateRun／verdict 一份：先不帶信任問題建一次看狀態。coverage 的理由只記第一則（apply_cap 逐則套用時只有
    # 第一次會改寫 coverage）；全部的信任問題都列在 status_reason
    if trust_problems and build(coverage, []).result()["status"] == "pass":
        coverage = [dict(c, state="pending", reason=f"審查紀錄未獲信任：{trust_problems[0]}")
                    if c["control_id"] == LLM_CONTROL and c["state"] == "pass" else c for c in coverage]
    return build(coverage, trust_problems).result(), (list(ev["findings"]) if ev else [])


def findings_out(record: dict | None, ev: dict | None, record_ref: str | None, reason: str | None) -> dict:
    """gate --findings-out（#318）：有效狀態的審查發現，給報告彙整讀，彙整不自己重新評估紀錄。
    每筆照抄紀錄的發現，policy_tier、validation_status、requires_human 換成有效狀態（裁決優先、tier 不得降級），
    並加上 high_risk（理由或 null）。沒有可用的紀錄 → findings 為空、record／commit 為 null、reason 寫明原因。
    政策讀不到時 evaluate 不產出有效發現（只驗證），這裡也就沒有發現。"""
    if record is None or ev is None:
        return {"gate": "G4", "record": None, "commit": None, "reason": reason, "findings": []}
    by_id = {f["id"]: f for f in record["findings"]}
    out = []
    for e in ev["findings"]:
        f = by_id[e["id"]]
        out.append({"id": e["id"], "rule_id": f["rule_id"], "title": f["title"], "policy_tier": e["policy_tier"],
                    "evidence_grade": f["evidence_grade"], "validation_status": e["validation_status"],
                    "requires_human": e["requires_human"], "ruling_ref": e["ruling_ref"],
                    "incident_confirmed": bool(e.get("incident_confirmed")), "high_risk": e["high_risk"],
                    "opinions": f["opinions"], "notes": f.get("notes")})
    return {"gate": "G4", "record": record_ref, "commit": record["commit"], "reason": None, "findings": out}


# GitHub 網頁操作（網頁編輯、squash）的提交者帳號：是 GitHub 本身，不是人
GITHUB_WEB_COMMITTERS = {"web-flow"}
LIST_COMMITS_LIMIT = 250   # pulls.listCommits 最多回傳 250 個 commit：到上限就列不全


def pr_contributors(commits) -> tuple[set[str], str | None]:
    """GitHub pulls.listCommits 的結果 → (PR 內 commit 的作者與提交者帳號（小寫）, 無法確認時的理由)。
    「不得自證」以前只排除 PR 開啟者（#603）：推送程式與紀錄的人只要不是開 PR 的帳號，就能自己 approve 並當確認者。
    有 commit 的作者或提交者認不出帳號（email 沒有連結 GitHub 帳號）、清單不是 list、或到 API 上限 → 無法確認（fail closed）。"""
    if not isinstance(commits, list):
        return set(), "commit 清單不是 list"
    if len(commits) >= LIST_COMMITS_LIMIT:
        return set(), f"PR 有 {LIST_COMMITS_LIMIT} 個以上的 commit，API 列不全"
    who: set[str] = set()
    unknown = 0
    for c in commits:
        for role in ("author", "committer"):
            login = (((c or {}).get(role) or {}) if isinstance(c, dict) else {}).get("login")
            login = str(login or "").strip().lower()
            if not login:
                unknown += 1
            elif login not in GITHUB_WEB_COMMITTERS:
                who.add(login)
    return who, (f"{unknown} 個 commit 作者／提交者認不出 GitHub 帳號" if unknown else None)


def load_contributors(path: str | None) -> tuple[set[str], str | None]:
    """--commits 的檔案 → pr_contributors。沒給 → 空集合、無問題（本機或非 PR 事件）；讀不到或不是 JSON → 無法確認。"""
    if not path:
        return set(), None
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        return set(), f"無法讀取 commit 清單（{type(e).__name__}）"
    return pr_contributors(data)


def trust_cap(changed_in_pr: bool, handle: str, pr_author: str | None, approvers: list[str],
              contributors: set[str] | frozenset = frozenset(), contributors_problem: str | None = None) -> str | None:
    """紀錄能否把 G4 推到 pass。回傳 None = 可信；否則回傳理由（閘門最高 pending）。
    紀錄由本 PR 新增或修改時不能自證：recorded_by 不得是 PR 作者，且必須是在目前 head SHA 上 approve 的
    非作者之一——確認紀錄的人要親自核准，不能只填別人的帳號（比照 rulings/ 的職責分離，AGENTS.md 規則 6；N6）。已在 base 分支上的紀錄經過另一個 PR 審查合併，視為可信。"""
    h = str(handle or "").lstrip("@").strip().lower()
    author = str(pr_author or "").lstrip("@").strip().lower()
    if not h:
        return "recorded_by.handle 未填，紀錄未經人確認"
    if not changed_in_pr:
        return None
    if contributors_problem:
        return f"審查紀錄由本 PR 新增／修改，但{contributors_problem}，無法確認確認者沒有參與本 PR 的變更（不得自證）"
    if author and h == author:
        return f"審查紀錄由本 PR 新增／修改，且 recorded_by 是 PR 作者 @{author}（不得自證）"
    pushers = {x.lstrip("@").strip().lower() for x in contributors}
    if h in pushers:
        return f"審查紀錄由本 PR 新增／修改，且 recorded_by @{h} 是本 PR commit 的作者或提交者（不得自證）"
    others = sorted({x.lstrip("@").strip().lower() for x in approvers if x.strip()} - {author, ""} - pushers)
    if not others:
        return "審查紀錄由本 PR 新增／修改，尚無非 PR 作者在目前 head 上 approve（approve 後再 push 需重新 approve）"
    if h not in others:
        return f"recorded_by @{h} 未在目前 head 上 approve（確認紀錄的人必須親自核准；目前核准者：{', '.join('@' + x for x in others)}）"
    return None


# 只採計有寫入權的人類帳號的核准（與 pr-gates.yml「取得目前 head 上的非作者 approve」相同）：公開 repo 上任何帳號都能
# approve；author_association 的 COLLABORATOR 包含只有 read／triage 權限的協作者、MEMBER 也不保證有寫入權（#547、#604）。
# review-record-trust.yml 以權限 API 查出 permission（maintain 回報為 write），帳號類型取自 user.type；沒有這兩個欄位
# （查詢失敗、舊格式）→ 不採計（fail closed）
TRUSTED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
WRITE_PERMISSIONS = {"admin", "write"}


def approvers_on_head(reviews: list[dict], pr_author: str, head_sha: str,
                      contributors: set[str] | frozenset = frozenset()) -> list[str]:
    """GitHub pulls.listReviews 的結果 → 在 head_sha 上 approve、且不是 PR 作者的帳號（小寫）。
    每人只看最後一次非 COMMENTED／PENDING 的 review：之後的 CHANGES_REQUESTED、DISMISSED 會取消先前的 approve。
    只採計 author_association 為 OWNER／MEMBER／COLLABORATOR、user.type 為 User、permission 為 admin／write 者（#547、#604）。
    名稱不用 trusted：CodeQL 的「secret」名稱規則包含 trusted，會把回傳的帳號清單當成機密（#230，比照 #208、#229）。"""
    last: dict[str, dict] = {}
    for r in reviews:
        login = ((r.get("user") or {}).get("login") or "").strip().lower()
        if not login or r.get("state") in ("COMMENTED", "PENDING"):
            continue
        last[login] = r
    author = str(pr_author or "").lstrip("@").strip().lower()
    pushers = {x.lstrip("@").strip().lower() for x in contributors}   # PR 內 commit 的作者／提交者（#603）
    return sorted(login for login, r in last.items()
                  if login != author and login not in pushers and r.get("state") == "APPROVED" and r.get("commit_id") == head_sha
                  and r.get("author_association") in TRUSTED_ASSOCIATIONS
                  and (r.get("user") or {}).get("type") == "User" and r.get("permission") in WRITE_PERMISSIONS)


def external_trust(records: dict[str, dict | None], pr_author: str, approvers: list[str],
                   cfg: dict, controls: set[str], policy_load: tuple | None = None,
                   contributors: set[str] | frozenset = frozenset(), contributors_problem: str | None = None) -> list[str]:
    """本 PR 新增／修改的外部紀錄 {路徑: 內容（無法解析為 None）} → 問題清單（空 = 全部可信）。
    policy_load：vibesec_policy.load_policy 的結果（沒給 → 這裡載入一次）；政策讀不到 → 無法判定，一律不可信（fail closed）。"""
    from vibesec_policy import load_policy
    policy_load = policy_load if policy_load is not None else load_policy(ROOT)
    problems = [f"{policy_load[1]}：無法判定外部紀錄是否可信"] if policy_load[1] and records else []
    for ref, rec in sorted(records.items()):
        if rec is None:
            problems.append(f"{ref}：無法解析"); continue
        ev = evaluate(rec, cfg, controls, pathlib.Path(ref), policy_load=policy_load)
        if ev["errors"]:
            problems.append(f"{ref}：違規：{ev['errors'][0]}"); continue
        cap = trust_cap(True, (rec.get("recorded_by") or {}).get("handle", ""), pr_author, approvers,
                        contributors, contributors_problem)
        if cap:
            problems.append(f"{ref}：{cap}")
    return problems


def ruling_caps(findings: list[dict], changed, pr_author: str | None, approvers: list[str], load,
                contributors: set[str] | frozenset = frozenset(), contributors_problem: str | None = None) -> list[str]:
    """本 PR 新增或修改的人工裁決同樣不能自證：以前只檢查審查紀錄，PR 可以不動紀錄、只新增一份把發現翻成 refuted 的
    ruling（decided_by 隨便填別人的帳號），G4 就變 pass，而那個人根本不必 approve（第二輪審查 M4）。
    規則同 trust_cap：decided_by 必須是在目前 head 上 approve 的非作者。changed(path) 判斷是否由本 PR 引入。"""
    out = []
    for f in findings or []:
        ref = f.get("ruling_ref")
        if not ref or not changed(ref):
            continue
        r = load(ref) or {}
        c = trust_cap(True, str(((r.get("decided_by") or {}) if isinstance(r, dict) else {}).get("handle") or ""),
                      pr_author, approvers, contributors, contributors_problem)
        if c:
            out.append(f"裁決 {ref}：" + c.replace("審查紀錄", "裁決").replace("recorded_by", "decided_by"))
    return out


def external_ruling_caps(records: dict[str, dict | None], changed_rulings: set[str], pr_author: str | None,
                         approvers: list[str], load, contributors: set[str] | frozenset = frozenset(),
                         contributors_problem: str | None = None) -> list[str]:
    """外部紀錄（不論本 PR 有沒有改紀錄本身）引用的裁決若由本 PR 新增或修改，同樣套用 ruling_caps（#600）。
    以前 external-trust 只看本 PR 改過的紀錄：base 上已有的外部紀錄，PR 只改它引用的 rulings/<id>.yaml
    （defer 改 refute、decided_by 填別人）就能翻轉結論，而那個人不必 approve。records：{路徑: 內容（無法解析為 None）}。"""
    out = []
    for ref, rec in sorted(records.items()):
        findings = (rec or {}).get("findings") if isinstance(rec, dict) else None
        if not isinstance(findings, list):
            continue
        caps = ruling_caps([f for f in findings if isinstance(f, dict)], lambda r: str(r).lstrip("./") in changed_rulings,
                           pr_author, approvers, load, contributors, contributors_problem)
        out += [f"{ref} 引用的{c}" for c in caps]
    return out


def gate_exit_code(gate: dict, mode: str) -> int:
    """gate 子指令的退出碼，用阻擋判定同一份「依計數阻擋」的規則（gate_verdict.blocks_by_count，#214）：enforce 下閘門 fail，
    或 findings_count 有 blocking（含待裁決的 blocking 發現，GLOSSARY.md）→ 1；其餘 0。以前只看 fail：待裁決的 blocking 在這一步
    exit 0、要到 summary 才擋。G4 不在 incomplete_gate_is_blocking_in_enforce，所以「未完成也擋」不適用（政策另案 #215）。"""
    from gate_verdict import blocks_by_count
    return 1 if mode == "enforce" and blocks_by_count(gate.get("status"), (gate.get("findings_count") or {}).get("blocking")) else 0


def changed_since(base: str, head: str, path: str) -> bool:
    """path 在 base..head 之間有變更（本 PR 新增或修改）。git 失敗時視為有變更（fail closed）。"""
    r = _git("diff", "--name-only", f"{base}...{head}", "--", path)
    return r.returncode != 0 or bool(r.stdout.strip())


def record_changed(base: str | None, head: str, path: str) -> bool:
    """紀錄是否該視為「由本次變更引入」。沒有 base 可比對（workflow_dispatch、本機）→ True：
    分不出紀錄是不是作者自己剛加的，就不採信（fail closed；第四次審視 CI-3）。"""
    return (not base) or changed_since(base, head, path)


_MD_SPECIAL = re.compile(r"([\\`*_\[\]()<>!|#~])")


def md_safe(text) -> str:
    """留言由 bot 身分發出：status_reason 會帶入審查紀錄的 coverage reason、檔名等受測方可控的字串，
    跳脫 Markdown／HTML 控制字元並把 @ 換成全形，避免以 bot 名義插入連結、圖片或 @mention（第二輪審查 L4）。"""
    t = str(text or "").replace("\r", " ").replace("\n", " ")
    return _MD_SPECIAL.sub(r"\\\1", t).replace("@", "＠")


def comment_markdown(gate: dict, record_ref: str | None, llm_findings=()) -> str:
    st = gate["status"]
    lines = ["<!-- vibesec-g4-llm-review -->", "### VibeSec G4 — 存取控制", "",
             "G4 靜態檢查已完成（隱形 Unicode / RLS / Agent tool allow-list / HITL / 單層 middleware / MCP resource indicator）。", "",
             f"**G4 狀態：`{md_safe(st)}`**——{md_safe(gate.get('status_reason'))}"]
    if record_ref:
        rows = list(llm_findings)
        if rows:
            lines += ["", "| 發現 | 規則 | tier | 狀態 | 需人工裁決 |", "|---|---|---|---|---|"]
            lines += [f"| {md_safe(f['id'])} | {md_safe(f['rule_id'])} | {md_safe(f['policy_tier'])} | {md_safe(f['validation_status'])} | {'是' if f['requires_human'] else ''} |"
                      for f in rows]
        else:
            lines += ["", "LLM 審查未產生 G4 發現。"]
    else:
        lines += ["", "LLM 審查（VS-G4-LLM-REVIEW）尚未執行或已過期：執行 `/vibesec-harness`，把 `reports/g4-review.yaml` 複製為 "
                      "`reviews/g4/<commit>.yaml` 提交（格式：`schemas/g4-review.schema.json`；受審範圍內的檔案在 head 的內容未變且涵蓋所有 PR 變更即持續有效）。"]
    lines += ["", "目前政策下 G4 `incomplete` / `pending` 不擋 merge；`fail` 只在 enforce 模式擋。"]
    return "\n".join(lines) + "\n"


def project_review_problem(record: dict, cfg: dict) -> str | None:
    """保留歷史紀錄的原始分級，現行專案閘門只採用符合目前外送政策的證據。"""
    if record.get("data_class") not in vibesec_providers.SENSITIVE_CLASSES:
        return "專案審查紀錄低於 confidential，需以核准的 provider 重新審查"
    permitted = set(cfg.get("local_providers") or [])
    used = {p["provider"] for p in record["providers"] if p["state"] == "ran"}
    used.update(op["provider"] for finding in record["findings"] for op in finding["opinions"])
    if not used <= permitted:
        return "專案審查使用未核准的敏感資料接收者"
    return None


def independent_call(payload: dict, files: dict) -> bool:
    """只有覆蓋整份受審範圍的第一輪簽章可證明獨立審查。"""
    scope = payload.get("review_scope")
    return (type(payload.get("round")) is int and payload["round"] == 1
            and payload.get("peer_opinions_included") is False
            and bool(files) and isinstance(scope, dict) and scope.get("files") == files)


def evaluate_project(record: dict, cfg: dict, *args, **kwargs) -> dict:
    ev = evaluate(record, cfg, *args, require_independent=True, **kwargs)
    if not ev["errors"] and (problem := project_review_problem(record, cfg)):
        ev["incomplete"].append(problem)
        ev["families"] = 0
        for finding in ev["findings"]:
            if not finding.get("ruling_ref"):
                finding.update(validation_status="pending", requires_human=True)
        for opinion in ev["opinion_counts"]:
            opinion.update(counted=False, reason=problem)
    return ev


def find_record(head: str, cfg: dict, controls: set[str], policy_load: tuple | None = None,
                base: str | None = None, *, require_base: bool = True) -> tuple[dict | None, dict | None, str | None, str | None]:
    """對 head 有效（依受審範圍 scope_freshness，#361；非 rebase 的 scope: diff 另查 review_scope_problem，#571）的紀錄。
    回傳 (record, evaluation, record_ref, 無紀錄時的理由)。
    base：PR 的目標分支；require_base=True（CI gate 預設）時沒有 base 不得把涵蓋當成通過（fail-closed）；
    require_base=False 僅供本機全樹掃描（g4_access.py）使用。"""
    from vibesec_policy import load_policy
    policy_load = policy_load if policy_load is not None else load_policy(ROOT)
    best = None; notes: list[str] = []
    for p in sorted(REVIEWS_DIR.glob("*.yaml")):
        rel = str(p.relative_to(PROJECT))
        link = symlink_in(PROJECT, rel)
        if link:
            notes.append(f"{rel}：{link} 是 symlink，審查紀錄不經連結讀取"); continue
        try:
            rec = _yaml(p)
        except yaml.YAMLError as e:
            notes.append(f"{rel} 無法解析（{type(e).__name__}）"); continue
        ev = evaluate_project(rec, cfg, controls, p, policy_load=policy_load)
        if ev["errors"]:
            notes.append(f"{rel} 違規：{ev['errors'][0]}"); continue
        # 非 rebase 的 scope: diff 仍保留 #571 的 diff_base 檢查（空範圍／只審最後一個 commit）；
        # rebase 後 commit 不再是 head 的祖先，改由下方的 scope_freshness 兩條規則（blob ID 未變＋PR 變更全涵蓋）把關
        if rec.get("scope") == "diff" and _git("merge-base", "--is-ancestor", rec["commit"], head).returncode == 0:
            scope_problem = review_scope_problem(rec, base, rec["commit"])
            if scope_problem:
                notes.append(f"{rel}：{scope_problem}"); continue
        ok, why = scope_freshness(ev, head, base, check_coverage=require_base)
        if not ok:
            notes.append(f"{rel}：{why}"); continue
        rank = (0 if rec["commit"] == head else 1, rec.get("reviewed_at") or "", rel)
        if best is None or (rank[0] < best[3][0]) or (rank[0] == best[3][0] and rank[1] > best[3][1]):
            best = (rec, ev, rel, rank)
    if best:
        return best[0], best[1], best[2], None
    reason = "G4 LLM 審查（VS-G4-LLM-REVIEW）未在 CI 執行，需由 /vibesec-harness 完成並提交 reviews/g4/<commit>.yaml"
    if notes:
        reason += "；既有紀錄不可用：" + "；".join(notes[:3])
    return None, None, None, reason


# ------------------------------------------------------------------ selftest
def _example() -> dict:
    return _yaml(ROOT / "docs/templates/g4-review.example.yaml")


def _example_ruling(fid: str, rule_id: str | None = None, commit: str | None = None) -> dict:
    """範例裁決，改成對範例審查紀錄裡 fid 那筆發現的裁決（rule_id、commit 預設取自範例紀錄，#572）。"""
    r = _yaml(ROOT / "docs/templates/human-ruling.example.yaml")
    ex = _example()
    r["finding_id"] = fid
    r["rule_id"] = rule_id or next((f["rule_id"] for f in ex["findings"] if f["id"] == fid), ex["findings"][0]["rule_id"])
    r["commit"] = commit or ex["commit"]
    r["minority_acknowledged"] = [{"role": "identity-authz", "provider": "openai-cloud", "response": "rejected", "comment": "gateway 未綁 owner"}]
    return r


def _ruling_for(rec: dict):
    """selftest 用的 ruling_loader：對 rec 第一筆發現的範例裁決（rule_id、commit 與該紀錄一致，#572）。"""
    f = rec["findings"][0]
    return lambda ref: _example_ruling(f["id"], f["rule_id"], rec["commit"])


def _static() -> dict:
    return {"gate": "G4", "status": "incomplete", "status_reason": "x", "mode": "shadow", "scope": "diff", "diff_base": None,
            "commit": None, "started_at": "2026-10-05T08:00:00+00:00", "finished_at": "2026-10-05T08:00:01+00:00",
            "tools": [{"name": "vibesec-g4-static", "version": "1.0.0", "state": "ran", "exit_code": 0, "output_ref": None, "duration_seconds": None}],
            "findings_count": {"blocking": 0, "advisory": 0},
            "coverage": [{"control_id": "VS-G4-RULES-FILE-UNICODE", "state": "pass", "reason": None},
                         {"control_id": LLM_CONTROL, "state": "pending", "reason": "x"}]}


def selftest() -> list[str]:
    """裁決的時間檢查（#586）讀 ruling._utcnow()：selftest 期間固定為 2026-12-01，不依賴真實時鐘。"""
    import datetime
    real_now = ruling_tool._utcnow
    ruling_tool._utcnow = lambda: datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    try:
        return _selftest()
    finally:
        ruling_tool._utcnow = real_now


def _make_stub_calls(rec: dict, scope_files: dict[str, str] | None = None) -> tuple[dict, dict[str, dict]]:
    """selftest 輔助：替 rec 的外部 provider／意見補上符合欄位的呼叫紀錄（不寫檔；回傳 (新紀錄, call_records)）。"""
    r = copy.deepcopy(rec)
    calls: dict[str, dict] = {}
    sfiles = dict(scope_files) if scope_files is not None else {}
    pmodels = {p["provider"]: p.get("model") for p in r["providers"]}
    for i, f in enumerate(r["findings"]):
        for j, o in enumerate(f["opinions"]):
            if o["provider"] in PROVIDER_ALIASES:
                continue
            ref = f"reviews/g4/calls/stub-{i}-{j}.json"
            o["raw_ref"] = ref
            payload = {
                "schema_version": "1.0", "called_at": "2026-10-05T08:00:00Z",
                "provider": o["provider"], "family": o["family"],
                "requested_model": o.get("model") or pmodels.get(o["provider"]),
                "model": o.get("model") if o.get("model") is not None else pmodels.get(o["provider"]),
                "role": o["role"], "prompt_version": o.get("prompt_version"),
                "data_class": r["data_class"], "state": "ran",
                "packet_sha256": "0" * 64, "round": o["round"],
                "peer_opinions_included": o["round"] >= 2,
                "review_scope": {"commit": r["commit"], "files": dict(sfiles)},
                "opinion": {"verdict": o["verdict"], "rationale": o.get("rationale")},
            }
            calls[ref] = {"payload": payload, "signature": "stub", "namespace": vibesec_signing.NAMESPACE,
                          "sha256": vibesec_signing.payload_sha256(payload)}
    for k, p in enumerate(r["providers"]):
        if p["provider"] in PROVIDER_ALIASES or p["state"] != "ran":
            continue
        ref = f"reviews/g4/calls/stub-p-{k}.json"
        p["raw_ref"] = ref
        payload = {
            "schema_version": "1.0", "called_at": "2026-10-05T08:00:00Z",
            "provider": p["provider"], "family": p["family"],
            "requested_model": p.get("model"), "model": p.get("model"),
            "role": r["roles"][0], "prompt_version": (r.get("prompt_versions") or {}).get(r["roles"][0]),
            "data_class": r["data_class"], "state": "ran",
            "packet_sha256": "0" * 64, "round": 1, "peer_opinions_included": False,
            "review_scope": {"commit": r["commit"], "files": dict(sfiles)},
            "opinion": {"opinions": [], "general": {"summary": "ok", "concerns": []}},
        }
        calls[ref] = {"payload": payload, "signature": "stub", "namespace": vibesec_signing.NAMESPACE,
                      "sha256": vibesec_signing.payload_sha256(payload)}
    return r, calls


def _selftest() -> list[str]:
    fails: list[str] = []
    cfg = load_cfg(); controls = known_controls()
    gate_schema = Draft202012Validator(json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")),
                                       format_checker=Draft202012Validator.FORMAT_CHECKER)
    _ok_verify = lambda data, sig: (True, "selftest")

    def eval_stub(r, cfg_=cfg, controls_=controls, path_=None, **kw):
        r2, calls = _make_stub_calls(r)
        return evaluate(r2, cfg_, controls_, path_, call_records=calls, verify_call=_ok_verify, **kw)

    def gate_of(rec, ev, fresh=True, trust_problems=()):
        g, _ = derive_gate(_static(), rec, ev, None if fresh else "過期", "reviews/g4/x.yaml" if fresh else None,
                           trust_problems=trust_problems) \
            if fresh else derive_gate(_static(), None, None, "紀錄過期", None)
        es = sorted(gate_schema.iter_errors(g), key=str)
        if es:
            fails.append(f"gate JSON 不符 schema：{es[0].message}")
        return g

    rec = _example()
    ev = eval_stub(rec)
    if ev["errors"]:
        fails.append(f"範例紀錄應通過：{ev['errors']}")
    if gate_of(rec, ev)["status"] != "pending":
        fails.append("範例（requires_human、無裁決）→ 閘門應為 pending")
    fid = rec["findings"][0]["id"]

    # 有效裁決 confirm → advisory 發現 confirmed，無 blocking → pass（規則須在政策上也是 advisory）
    r2 = copy.deepcopy(rec); r2["findings"][0].update(ruling_ref=f"rulings/{fid}.yaml", policy_tier="advisory",
                                                      rule_id="vibesec.g4.single-middleware-authz")
    ev2 = eval_stub(r2, ruling_loader=_ruling_for(r2))
    if ev2["errors"]:
        fails.append(f"附有效裁決應通過：{ev2['errors']}")
    elif (ev2["findings"][0]["validation_status"], ev2["findings"][0]["requires_human"]) != ("confirmed", False):
        fails.append("裁決 confirm 後有效狀態應為 confirmed / requires_human false")
    elif gate_of(r2, ev2)["status"] != "pass":
        fails.append("advisory 發現經裁決 confirm、無其他缺口 → 閘門應為 pass")
    # blocking + 裁決 confirm → fail
    r3 = copy.deepcopy(r2); r3["findings"][0]["policy_tier"] = "blocking"
    ev3 = eval_stub(r3, ruling_loader=_ruling_for(r3))
    if ev3["errors"] or gate_of(r3, ev3)["status"] != "fail":
        fails.append("blocking 發現經裁決 confirm → 閘門應為 fail")
    # 紀錄不能把政策 blocking 的規則降為 advisory（schema 只收 vibesec.g4.*；本 repo L3 下 missing-owner-filter 等由
    # tier_overrides 升為 blocking）。政策下沒有任何 G4 blocking 規則時，以 risk_tier L3 的同一份政策檔驗證
    import vibesec_policy
    pol = vibesec_policy.Policy(ROOT)
    if not any(r.startswith("vibesec.g4.") for r in pol.effective_blocking()):
        pol = vibesec_policy.Policy(ROOT, risk_tier="L3")
    g4_blocking = sorted(r for r in pol.effective_blocking() if r.startswith("vibesec.g4."))
    if not g4_blocking:
        fails.append("政策（含 L3 tier_overrides）沒有任何 vibesec.g4.* blocking 規則，無法驗證紀錄降級")
    saved_policy = vibesec_policy.Policy
    vibesec_policy.Policy = lambda *a, **k: pol
    try:
        for rid in g4_blocking:
            rd = copy.deepcopy(r2); rd["findings"][0].update(rule_id=rid, policy_tier="advisory")
            evd = eval_stub(rd, ruling_loader=_ruling_for(rd))
            gd = gate_of(rd, evd)
            if evd["errors"] or evd["findings"][0]["policy_tier"] != "blocking" or gd["status"] != "fail" \
                    or gd["findings_count"]["blocking"] < 1:
                fails.append(f"紀錄把政策 blocking 的 {rid} 寫成 advisory、裁決 confirm → 應以 blocking 計且閘門 fail（{gd['status']}）")
            if not any("不得降級" in e for e in evd["incomplete"]):
                fails.append(f"{rid}：紀錄 tier 低於政策應記入 incomplete")
            # 高風險（政策 blocking）即使紀錄寫 advisory，family 不足也必須交人工
            rh = copy.deepcopy(rec); fh = rh["findings"][0]
            fh.update(rule_id=rid, policy_tier="advisory", requires_human=False, ruling_ref=None)
            fh["opinions"] = [dict(o, verdict="confirm", minority=False) for o in fh["opinions"] if o["family"] == fh["opinions"][0]["family"]]
            if not any("requires_human 必須為 true" in e for e in eval_stub(rh)["errors"]):
                fails.append(f"{rid}：政策 blocking、只有一個 family 的意見 → requires_human 必須為 true（紀錄寫 advisory 不能跳過）")
    finally:
        vibesec_policy.Policy = saved_policy

    # 紀錄比政策嚴（advisory 規則宣告 blocking）→ 採較嚴者、不記 incomplete
    rs = copy.deepcopy(r2); rs["findings"][0]["policy_tier"] = "blocking"
    evs = eval_stub(rs, ruling_loader=_ruling_for(rs))
    if evs["findings"][0]["policy_tier"] != "blocking" or any("不得降級" in e for e in evs["incomplete"]):
        fails.append("紀錄宣告比政策嚴的 tier → 應採 blocking、不記降級")
    # 政策載入失敗 → 不分類任何發現、記未完成原因、閘門 incomplete（以前 LLM 發現一律以 blocking 照樣判定：
    # 經裁決 confirm 就報 fail，原因寫錯）。紀錄本身的違規檢查照樣執行：external-trust 只看 errors，
    # 跳過檢查會讓違規的紀錄被判為可信
    with vibesec_policy.broken_policy_root() as bpr:
        broken = vibesec_policy.load_policy(bpr)
    evb = eval_stub(r2, ruling_loader=_ruling_for(r2), policy_load=broken)
    if evb["findings"] or evb["errors"] or not any(e.startswith(vibesec_policy.POLICY_UNREADABLE + "（") for e in evb["incomplete"]) \
            or gate_of(r2, evb)["status"] != "incomplete":
        fails.append(f"阻擋政策無法載入 → 不分類 LLM 發現、記 incomplete、閘門 incomplete（得到 {evb}）")
    rbad = copy.deepcopy(r2); rbad["findings"][0]["opinions"][0]["provider"] = "ghost-provider"
    evbad = eval_stub(rbad, ruling_loader=_ruling_for(rbad), policy_load=broken)
    if not any("未執行的 provider" in e for e in evbad["errors"]) or evbad["findings"]:
        fails.append(f"阻擋政策無法載入 → 紀錄的違規檢查照樣執行（意見來自未執行的 provider 應記入 errors；得到 {evbad['errors']}）")
    # 無發現、兩 family、coverage pass → pass
    r4 = copy.deepcopy(rec); r4["findings"] = []; r4["coverage"] = [{"control_id": LLM_CONTROL, "state": "pass", "reason": None}]
    ev4 = eval_stub(r4)
    if ev4["errors"] or ev4["incomplete"] or gate_of(r4, ev4)["status"] != "pass":
        fails.append(f"無發現且 coverage pass → 閘門應為 pass（{ev4}）")
    # blocking 發現、模型一致 confirm、requires_human false、無裁決 → pending（不是 pass）
    r6 = copy.deepcopy(rec); f6 = r6["findings"][0]
    f6.update(policy_tier="blocking", requires_human=False, validation_status="pending", ruling_ref=None)
    for o in f6["opinions"]:
        o.update(verdict="confirm", minority=False)
    ev6 = eval_stub(r6)
    if ev6["errors"]:
        fails.append(f"一致 confirm 的 blocking 發現應能通過驗證：{ev6['errors']}")
    elif gate_of(r6, ev6)["status"] != "pending":
        fails.append("未裁決的 blocking 發現 → 閘門應為 pending，不是 pass")
    elif ev6["findings"][0]["requires_human"] is not True:
        fails.append("一致 confirm、blocking、無裁決 → 有效狀態 requires_human 必須為 true（#502：否則 ruling.py 不受理、summary 不列）")
    else:
        fo6 = findings_out(r6, ev6, "reviews/g4/x.yaml", None)["findings"][0]
        as_finding = {"id": fo6["id"], "rule_id": fo6["rule_id"], "review": {"requires_human": fo6["requires_human"],
                                                                           "opinions": fo6["opinions"]}}
        rul6 = _example_ruling(f6["id"], f6["rule_id"], r6["commit"])
        rul6["minority_acknowledged"] = []   # 兩方都 confirm：裁決 confirm 時沒有要回應的不同意見
        if (e6 := ruling_tool.check(rul6, as_finding)):
            fails.append(f"一致 confirm 的 blocking 發現（#502）：ruling.check 應受理 confirm 裁決（得到 {e6}）")
    # advisory、一致 confirm、無裁決：不交人工（#502 只針對 blocking）
    r6a = copy.deepcopy(r6); r6a["findings"][0].update(policy_tier="advisory", rule_id="vibesec.g4.rules-file-invisible-unicode")
    ev6a = eval_stub(r6a)
    got6a = [(x["policy_tier"], x["high_risk"], x["requires_human"]) for x in ev6a["findings"]]
    if ev6a["errors"] or got6a != [("advisory", None, False)]:
        fails.append(f"advisory、非高風險、一致 confirm → 有效狀態不需 requires_human（#502 只針對 blocking；得到 {ev6a['errors']}、{got6a}）")
    # 靜態 blocking 永遠 fail
    s = _static(); s["findings_count"]["blocking"] = 1
    if derive_gate(s, r4, ev4, None, "x")[0]["status"] != "fail":
        fails.append("靜態 blocking → fail")
    # 重現：審查紀錄有效時，靜態結果 coverage 的 untested（READ_ERR、MCP 檢查無法執行）不得被忽略而報 pass
    for cid, why in (("VS-G4-AGENT-TOOL-ALLOWLIST", "無法讀取：app.py（PermissionError）"),
                     ("VS-G4-MCP-RESOURCE-INDICATOR", "MCP resource indicator 檢查無法執行")):
        s = _static(); s["coverage"].append({"control_id": cid, "state": "untested", "reason": why})
        g, _ = derive_gate(s, r4, ev4, None, "x")
        if g["status"] == "pass" or why not in (g["status_reason"] or ""):
            fails.append(f"有效審查紀錄 + 靜態 {cid} untested → 不得為 pass，並寫明原因（得到 {g['status']}：{g['status_reason']}）")
    # 無紀錄／過期 → incomplete
    if gate_of(None, None, fresh=False)["status"] != "incomplete":
        fails.append("無有效紀錄 → incomplete")

    def bad(label, mutate, expect, key="errors"):
        r = copy.deepcopy(rec); mutate(r)
        got = evaluate(r, cfg, controls, None)[key]
        if not any(expect in e for e in got):
            fails.append(f"應被擋下但沒有：{label}（{got}）")
    bad("family 與 providers.yaml 不符", lambda r: r["providers"][1].update(family="glm"), "family 應為")
    bad("未知 provider", lambda r: r["providers"][1].update(provider="mystery-llm"), "不在 config/providers.yaml")
    bad("意見來自未執行的 provider", lambda r: r["providers"][1].update(state="error"), "未執行的 provider")
    bad("分歧卻不交人工", lambda r: r["findings"][0].update(requires_human=False), "requires_human 必須為 true")
    def unmarked_split(r):   # #500：判斷分歧但沒有任何意見標 minority
        for o in r["findings"][0]["opinions"]:
            o["minority"] = False
    bad("分歧但沒有標 minority（#500）", unmarked_split, "沒有任何意見標 minority")
    bad("無裁決卻 confirmed", lambda r: r["findings"][0].update(validation_status="confirmed"), "只能是 pending")
    bad("只有模型意見卻 E3", lambda r: r["findings"][0].update(evidence_grade="E3"), "最高 E2")
    bad("缺 VS-G4-LLM-REVIEW", lambda r: r["coverage"][0].update(control_id="VS-G4-RULES-FILE-UNICODE"), "coverage 缺")
    bad("catalog 外的控制", lambda r: r["coverage"].append({"control_id": "ASVS5-V99.99", "state": "pass", "reason": None}), "不在 config/catalogs")
    bad("裁決指向別的發現", lambda r: r["findings"][0].update(ruling_ref="rulings/VS-20261003-1a2b3c4d.yaml"), "不存在")
    bad("只有一個 family", lambda r: r["providers"][1].update(state="timeout"), "個 family 實際執行", key="incomplete")
    bad("必要角色缺席", lambda r: r.update(roles=["architecture"]), "必要角色缺席", key="incomplete")

    def minority_vanishes(r):   # 第 1 輪 refute 的 provider 在之後的輪次缺席（逾時），另一方第 3 輪 confirm
        f = r["findings"][0]
        f["opinions"] = [o for o in f["opinions"] if not (o["provider"] == "openai-cloud" and o["round"] == 3)]
        for o in f["opinions"]:
            o["minority"] = False
        f["requires_human"] = False
    bad("第 1 輪 refute 後缺席，少數意見不得消失", minority_vanishes, "requires_human 必須為 true")
    bad("資料分級超出 provider 允許範圍", lambda r: r.update(data_class="confidential"), "不得外傳")
    bad("缺 data_class", lambda r: r.pop("data_class"), "data_class")
    # 輪次結構：範例 findings[0] 的意見為 [claude r1, openai r1, claude r2, openai r2]
    def only_round2(r):        # 拿掉所有第 1 輪：只剩交叉輪，沒有獨立的第一輪
        f = r["findings"][0]; f["opinions"] = [o for o in f["opinions"] if o["round"] != 1]
    def one_key_no_round1(r):  # openai 只有第 2 輪
        f = r["findings"][0]; f["opinions"] = [o for o in f["opinions"] if not (o["provider"] == "openai-cloud" and o["round"] == 1)]
    def skip_round2(r):        # 第 1 輪之後直接跳到第 3 輪
        for o in r["findings"][0]["opinions"]:
            if o["round"] == 2: o["round"] = 3
    def duplicate_round1(r):   # 同一（角色, provider）第 1 輪兩筆
        f = r["findings"][0]; f["opinions"].append(dict(f["opinions"][0], verdict="refute"))
    bad("只有交叉輪、沒有第 1 輪獨立意見", only_round2, "沒有第 1 輪獨立意見")
    bad("某個（角色, provider）缺第 1 輪", one_key_no_round1, "openai-cloud 沒有第 1 輪獨立意見")
    bad("跳過第 2 輪直接第 3 輪", skip_round2, "沒有第 2 輪")
    bad("同一（角色, provider）同一輪多筆意見", duplicate_round1, "每輪只能一筆")
    r_ok = copy.deepcopy(rec)   # 第 1 輪之後缺席（例如逾時）是允許的：只要第 1 輪在、沒有跳輪
    r_ok["findings"][0]["opinions"] = [o for o in r_ok["findings"][0]["opinions"]
                                       if not (o["provider"] == "openai-cloud" and o["round"] == 2)]
    _round_errs = [e for e in evaluate(r_ok, cfg, controls, None)["errors"] if "輪" in e]
    if _round_errs:
        fails.append(f"第 1 輪之後缺席不應觸發輪次錯誤（得到 {_round_errs}）")
    r_rounds = copy.deepcopy(rec)
    # 範例紀錄最多到第 2 輪：上限設為 1（不允許交叉輪）時第 2 輪必須被拒絕
    if not any("輪超過上限" in e for e in evaluate(r_rounds, {**cfg, "max_round": 1}, controls, None)["errors"]):
        fails.append("超過 max_cross_rounds 的輪次必須拒絕")
    # 一個 family 且無發現 → incomplete（不是 pass）
    r5 = copy.deepcopy(r4); r5["providers"][1]["state"] = "missing"
    ev5 = evaluate(r5, cfg, controls, None)
    if gate_of(r5, ev5)["status"] != "incomplete":
        fails.append("family < min → 閘門應為 incomplete")
    # 資料分級不允許而拒收（refused）照實記錄：紀錄通過 schema，不算 family，gate 的 tools 仍符合 gate-result schema
    r6 = copy.deepcopy(r4); r6["providers"][1]["state"] = "refused"
    ev6 = evaluate(r6, cfg, controls, None)
    g6 = gate_of(r6, ev6)
    if ev6["errors"] or g6["status"] != "incomplete" or not any("refused" in e for e in ev6["incomplete"]):
        fails.append(f"refused 的 provider 不算 family、紀錄仍有效（errors {ev6['errors']}、gate {g6['status']}）")
    if any(t["state"] == "refused" for t in g6["tools"]):
        fails.append("gate 的 tools 不得出現 refused（gate-result schema 沒有此值）")
    # 接線（#183）：provider 的 tool 列是 gate_result.tool 的形狀；refused → missing、exit_code 3，其餘照實記錄
    want = [gate_result.tool(p["provider"], "missing" if p["state"] == "refused" else p["state"], version=p.get("model"),
                             exit_code=3 if p["state"] == "refused" else None, output_ref="reviews/g4/x.yaml")
            for p in r6["providers"]]
    got = g6["tools"][-len(r6["providers"]):]
    if got != want or [list(t) for t in got] != [list(t) for t in want]:
        fails.append(f"provider 的 tool 列應為 gate_result.tool 的形狀（refused → missing／exit 3）（得到 {got}）")
    # 信任上限：本 PR 新增的紀錄不能自證
    if trust_cap(False, "appsec-lead", "author", []) is not None:
        fails.append("已在 base 上的紀錄（未在本 PR 變更）應可信")
    if trust_cap(True, "appsec-lead", "author", []) is None:
        fails.append("本 PR 新增的紀錄、無非作者 approve → 應不可信")
    if trust_cap(True, "appsec-lead", "author", ["author"]) is None:
        fails.append("只有 PR 作者自己 approve → 應不可信")
    if trust_cap(True, "@Author", "author", ["reviewer"]) is None:
        fails.append("recorded_by 是 PR 作者（大小寫、@ 不同）→ 應不可信")
    if trust_cap(True, "reviewer", "author", ["Reviewer"]) is not None:
        fails.append("recorded_by 是非作者核准者（大小寫不同）→ 應可信")
    if trust_cap(True, "appsec-lead", "author", ["reviewer"]) is None:
        fails.append("recorded_by 不是核准者（只填別人的帳號）→ 應不可信")
    if trust_cap(False, "", "author", ["reviewer"]) is None:
        fails.append("recorded_by.handle 空白 → 應不可信")
    # 留言跳脫：受測方字串不得插入連結、圖片、@mention
    _md = comment_markdown({"status": "pending", "status_reason": "x](https://evil.example) ![i](https://e/x.png) @someone <img src=x>"}, None)
    if "@someone" in _md or "](https://evil" in _md or "<img" in _md.replace("\\<img", ""):
        fails.append(f"comment_markdown 應跳脫受測方字串：{_md}")
    # 本 PR 改過的裁決同樣不能自證（M4）
    _rl = {"rulings/a.yaml": {"decided_by": {"handle": "author"}}, "rulings/b.yaml": {"decided_by": {"handle": "someone"}},
           "rulings/c.yaml": {"decided_by": {"handle": "Reviewer"}}}
    _fs = [{"ruling_ref": k} for k in _rl] + [{"ruling_ref": None}]
    _rc = ruling_caps(_fs, lambda ref: True, "author", ["reviewer"], _rl.get)
    if len(_rc) != 2 or not any("a.yaml" in x for x in _rc) or not any("b.yaml" in x for x in _rc):
        fails.append(f"本 PR 改過的裁決：decided_by 是作者或非核准者 → 不可信；核准者 → 可信（得到 {_rc}）")
    if ruling_caps(_fs, lambda ref: False, "author", [], _rl.get):
        fails.append("裁決不是本 PR 引入（已在 base 上）→ 不設上限")
    if record_changed(None, "HEAD", "reviews/g4/x.yaml") is not True or record_changed("", "HEAD", "reviews/g4/x.yaml") is not True:
        fails.append("沒有 base 可比對 → 紀錄應視為本次變更引入（fail closed）")
    # 信任問題交給閘門判定（#213；以前由 apply_cap 在判定之外改寫）：當成待人工裁決「審查紀錄未獲信任：…」。
    # 不算信任問題時會 pass → pending，且 VS-G4-LLM-REVIEW coverage 降為 pending；本來就不是 pass → 狀態與 coverage 不變
    llm_cov = lambda g: next(c for c in g["coverage"] if c["control_id"] == LLM_CONTROL)
    g4p = gate_of(r4, ev4, trust_problems=["x", "y"])
    if g4p["status"] != "pending" or llm_cov(g4p)["state"] != "pending" or llm_cov(g4p)["reason"] != "審查紀錄未獲信任：x" \
            or "待人工裁決：審查紀錄未獲信任：x" not in (g4p["status_reason"] or "") or "待人工裁決：審查紀錄未獲信任：y" not in g4p["status_reason"]:
        fails.append(f"不可信的 pass → pending、理由列為待人工裁決、VS-G4-LLM-REVIEW coverage 降為 pending（得到 {g4p['status']}："
                     f"{g4p['status_reason']}、{llm_cov(g4p)}）")
    # coverage pending 是「待併入」（GLOSSARY.md，#518）：這裡沒有後續步驟會補上，最終判定（阻擋判定、summary 消費前）
    # 視同未實測 → incomplete；閘門 JSON 自報的 pending 只是組裝當下的狀態。docs/05「信任上限」依此描述
    import gate_verdict
    if gate_verdict.finalize(g4p)["status"] != "incomplete":
        fails.append(f"不可信紀錄：最終判定應為 incomplete（coverage 待併入視同未實測，#518；得到 {gate_verdict.finalize(g4p)['status']}）")
    gf, _ = derive_gate({**_static(), "findings_count": {"blocking": 1, "advisory": 0}}, r4, ev4, None, "x", trust_problems=["x"])
    if gf["status"] != "fail" or llm_cov(gf)["state"] != "pass" or "審查紀錄未獲信任：x" not in (gf["status_reason"] or ""):
        fails.append(f"信任問題不得把 fail 改掉、本來就不是 pass 時 coverage 不變，但理由仍要寫明（得到 {gf['status']}、{llm_cov(gf)}）")
    if hasattr(sys.modules[__name__], "apply_cap"):
        fails.append("apply_cap 應已移除：狀態只由閘門判定產出")
    # 回傳（閘門結果, 審查發現）：閘門結果不再帶私有欄位 _llm_findings（以前寫檔前要記得 pop）
    g_rh, llm_rh = derive_gate(_static(), rec, ev, None, "x")
    if "_llm_findings" in g_rh or [f["id"] for f in llm_rh] != [fid]:
        fails.append(f"審查發現另外回傳、閘門結果沒有 _llm_findings（得到 {list(g_rh)}、{llm_rh}）")
    # 待裁決的 blocking 發現（#211）：計入 findings_count、status pending、理由用 GateRun.awaiting_blocking 的固定開頭
    r6b = copy.deepcopy(rec); f6b = r6b["findings"][0]
    f6b.update(policy_tier="blocking", requires_human=False, validation_status="pending", ruling_ref=None)
    for o in f6b["opinions"]:
        o.update(verdict="confirm", minority=False)
    g6p = gate_of(r6b, eval_stub(r6b))
    if g6p["status"] != "pending" or g6p["findings_count"]["blocking"] != 1 or gate_result.AWAITING_BLOCKING_PREFIX not in (g6p["status_reason"] or ""):
        fails.append(f"待裁決的 blocking → pending、計入 findings_count（得到 {g6p['status']}、{g6p['findings_count']}：{g6p['status_reason']}）")
    # 一份 coverage（#213）：判定看輸出的完整 coverage；紀錄的 untested 經 coverage、pending 仍是未完成原因（status 都是 incomplete）
    ru = copy.deepcopy(r4); ru["coverage"] = [{"control_id": LLM_CONTROL, "state": "untested", "reason": "逾時"}]
    evu = eval_stub(ru); gu = gate_of(ru, evu)
    if gu["status"] != "incomplete" or f"{LLM_CONTROL} 未實測（逾時）" not in (gu["status_reason"] or "") \
            or [g["control_id"] for g in evu.get("coverage_gaps") or []] != [LLM_CONTROL]:
        fails.append(f"紀錄 coverage untested → incomplete、經 coverage 寫明、evaluate 回傳結構化缺口（得到 {gu['status']}：{gu['status_reason']}、{evu.get('coverage_gaps')}）")
    rp = copy.deepcopy(r4); rp["coverage"] = [{"control_id": LLM_CONTROL, "state": "pending", "reason": "待補"}]
    evp = eval_stub(rp); gp = gate_of(rp, evp)
    if gp["status"] != "incomplete" or f"coverage {LLM_CONTROL}: pending（待補）" not in (gp["status_reason"] or ""):
        fails.append(f"紀錄 coverage pending → 仍是未完成原因、incomplete（不得因判定看 coverage 而變 pass；得到 {gp['status']}：{gp['status_reason']}）")
    if not any(i.startswith(f"coverage {LLM_CONTROL}: untested") for i in evu["incomplete"]):
        fails.append("evaluate 的 incomplete 照舊列出 coverage 缺口（check 子指令的輸出不變）")
    # 控制重複：紀錄 coverage 與靜態檢查同一個控制、或紀錄內重複 → 合併成一筆，state 取較嚴者，理由串接（#213 決定 2）
    rdup = copy.deepcopy(r4); rdup["coverage"] = [{"control_id": LLM_CONTROL, "state": "pass", "reason": None},
                                                {"control_id": "ASVS5-V8.2", "state": "untested", "reason": "LLM 未審"},
                                                {"control_id": LLM_CONTROL, "state": "pending", "reason": "補件"}]
    evdup = eval_stub(rdup)
    try:
        gdup, _ = derive_gate({**_static(), "coverage": [{"control_id": "ASVS5-V8.2", "state": "pass", "reason": None},
                                                         {"control_id": LLM_CONTROL, "state": "pending", "reason": "x"}]},
                              rdup, evdup, None, "x")
    except ValueError as e:   # 沒有合併時 GateRun 會拒絕重複的控制
        gdup = {"coverage": [], "status": f"例外 {e}"}
    cov = [(c["control_id"], c["state"]) for c in gdup["coverage"]]
    if cov != [("ASVS5-V8.2", "untested"), (LLM_CONTROL, "pending")] or gdup["status"] != "incomplete":
        fails.append(f"重複的控制合併成一筆、取較嚴的 state（得到 {cov}、{gdup['status']}）")
    r6 = copy.deepcopy(r4); r6["recorded_by"]["handle"] = ""
    ev6 = evaluate(r6, cfg, controls, None)
    if ev6["errors"] or not any("handle 未填" in i for i in ev6["incomplete"]):
        fails.append("handle 空白：schema 應接受（harness 照 SKILL 留空），但列為缺口")
    if "pending" not in comment_markdown(gate_of(rec, ev), "x", llm_rh) or fid not in comment_markdown(gate_of(rec, ev), "x", llm_rh):
        fails.append("留言應列出狀態與發現")
    # 核准者：與 pr-gates.yml 的 approve 擷取規則相同
    head = "a" * 40
    rv = lambda login, state, commit=head, assoc="COLLABORATOR", perm="write", kind="User": {
        "user": {"login": login, "type": kind}, "state": state, "commit_id": commit, "author_association": assoc,
        "permission": perm}
    cases = [
        ([rv("Reviewer", "APPROVED")], ["reviewer"], "非作者在 head 上 approve → 採計（小寫）"),
        ([rv("author", "APPROVED")], [], "PR 作者自己 approve → 不採計"),
        ([rv("reviewer", "APPROVED", "b" * 40)], [], "approve 在舊 commit 上 → 不採計"),
        ([rv("reviewer", "APPROVED", assoc="NONE")], [], "沒有 repo 寫入關係 → 不採計"),
        ([rv("reviewer", "APPROVED", perm="read")], [], "read 權限的 COLLABORATOR → 不採計（#547）"),
        ([rv("reviewer", "APPROVED", perm="triage")], [], "triage 權限 → 不採計"),
        ([rv("reviewer", "APPROVED", perm=None)], [], "權限查詢失敗（null）→ 不採計（fail closed）"),
        ([{k: v for k, v in rv("reviewer", "APPROVED").items() if k != "permission"}], [], "沒有 permission 欄位（舊格式）→ 不採計"),
        ([rv("reviewer", "APPROVED", perm="admin")], ["reviewer"], "admin → 採計"),
        ([rv("ci-helper", "APPROVED", kind="Bot")], [], "Bot 帳號即使有 write → 不採計（#604）"),
        ([rv("reviewer", "APPROVED", kind=None)], [], "沒有帳號類型 → 不採計"),
        ([rv("reviewer", "APPROVED"), rv("reviewer", "CHANGES_REQUESTED")], [], "approve 後 request changes → 取消"),
        ([rv("reviewer", "APPROVED"), rv("reviewer", "DISMISSED")], [], "approve 被 dismiss → 取消"),
        ([rv("reviewer", "APPROVED"), rv("reviewer", "COMMENTED")], ["reviewer"], "approve 後只留言 → 仍採計"),
    ]
    for reviews, want, why in cases:
        if approvers_on_head(reviews, "Author", head) != want:
            fails.append(f"approvers_on_head：{why}（得到 {approvers_on_head(reviews, 'Author', head)}）")
    ext = copy.deepcopy(r4); ext["recorded_by"]["handle"] = "reviewer"
    ref = f"reviews/g4/external/{ext['commit']}.yaml"
    if external_trust({ref: ext}, "author", ["reviewer"], cfg, controls):
        fails.append("外部紀錄：recorded_by 是在 head 上 approve 的非作者 → 應可信")
    if not external_trust({ref: ext}, "author", [], cfg, controls):
        fails.append("外部紀錄：沒有非作者 approve → 應不可信")
    ext_self = copy.deepcopy(ext); ext_self["recorded_by"]["handle"] = "author"
    if not external_trust({ref: ext_self}, "author", ["reviewer"], cfg, controls):
        fails.append("外部紀錄：recorded_by 是 PR 作者 → 應不可信")
    if not external_trust({f"reviews/g4/external/{'c' * 40}.yaml": ext}, "author", ["reviewer"], cfg, controls):
        fails.append("外部紀錄：檔名與 commit 不符 → 應違規")
    if not external_trust({ref: None}, "author", ["reviewer"], cfg, controls):
        fails.append("外部紀錄：無法解析 → 應不可信")
    # 政策讀不到 → 無法判定紀錄是否可信（fail closed）：合法、已 approve 的紀錄也不可信
    got = external_trust({ref: ext}, "author", ["reviewer"], cfg, controls, policy_load=broken)
    if not any(vibesec_policy.POLICY_UNREADABLE in x for x in got):
        fails.append(f"外部紀錄：政策讀不到 → 應不可信並寫明原因（得到 {got}）")
    # gate 子指令的退出碼依受信任政策的 mode（#201；以前取 --mode、預設 shadow）：閘門結果是 fail 時，政策 enforce → exit 1、
    # 政策 shadow → exit 0。--mode 已移除（#203，ADR 0002）：傳了 → argparse exit 2
    import contextlib, io, tempfile as _tf
    import vibesec_policy
    real_load = vibesec_policy.load_policy
    with _tf.TemporaryDirectory() as d:
        failing = dict(_static(), status="fail", findings_count={"blocking": 1, "advisory": 0},
                       coverage=[{"control_id": "VS-G4-RULES-FILE-UNICODE", "state": "fail", "reason": None},
                                 {"control_id": LLM_CONTROL, "state": "pending", "reason": "x"}])
        sp = pathlib.Path(d, "static.json"); sp.write_text(json.dumps(failing), encoding="utf-8")
        try:
            for mode, want in (("enforce", 1), ("shadow", 0)):
                with vibesec_policy.mode_policy_root(f"mode: {mode}") as pr:
                    vibesec_policy.load_policy = lambda root=None, **kw: real_load(pr, **kw)
                    out = pathlib.Path(d, f"gate-{mode}.json")
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc = main(["gate", "--static", str(sp), "--head", "HEAD", "--out", str(out)])
                g = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
                if rc != want or g.get("status") != "fail":
                    fails.append(f"gate：閘門結果 fail、政策 {mode} → exit {want}（得到 exit {rc}、{g.get('status')}）")
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = main(["gate", "--static", str(sp), "--head", "HEAD", "--mode", "shadow"])
            except SystemExit as e:
                rc = e.code
            if rc != 2:
                fails.append(f"gate：帶已移除的 --mode → argparse exit 2（得到 {rc}）")
        finally:
            vibesec_policy.load_policy = real_load
    # 退出碼與阻擋判定一致（#214）：enforce 下閘門 fail，或有 blocking 計數（含待裁決的 blocking 發現）→ 1；以前只看 fail，
    # 待裁決的 blocking 在這一步 exit 0、要到 summary 才擋
    pend_b = {"status": "pending", "findings_count": {"blocking": 1, "advisory": 0}}
    for gate, mode, want in [(pend_b, "enforce", 1), (pend_b, "shadow", 0), ({"status": "fail", "findings_count": {"blocking": 0}}, "enforce", 1),
                             ({"status": "pending", "findings_count": {"blocking": 0}}, "enforce", 0),
                             ({"status": "incomplete", "findings_count": {"blocking": 0}}, "enforce", 0),
                             ({"status": "pass", "findings_count": {"blocking": 0}}, "enforce", 0)]:
        try:
            got = gate_exit_code(gate, mode)
        except Exception as e:
            got = f"例外 {type(e).__name__}"
        if got != want:
            fails.append(f"gate 的退出碼：{gate['status']}、blocking {gate['findings_count']['blocking']}、{mode} → {want}（得到 {got}）")
    # 接線：gate 子指令經 main() 用 gate_exit_code（組裝暫時換成回傳「pending 但有計數」的閘門，政策換成暫存政策）
    real_derive = derive_gate
    g = globals()
    try:
        g["derive_gate"] = lambda *a, **k: (dict(_static(), status="pending", findings_count={"blocking": 1, "advisory": 0}), [])
        with _tf.TemporaryDirectory() as d:
            sp = pathlib.Path(d, "static.json"); sp.write_text(json.dumps(_static()), encoding="utf-8")
            for mode, want in (("enforce", 1), ("shadow", 0)):
                with vibesec_policy.mode_policy_root(f"mode: {mode}") as pr:
                    vibesec_policy.load_policy = lambda root=None, **kw: real_load(pr, **kw)
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc = main(["gate", "--static", str(sp), "--head", "HEAD", "--out", str(pathlib.Path(d, "o.json"))])
                if rc != want:
                    fails.append(f"gate 子指令：pending＋待裁決的 blocking、政策 {mode} → exit {want}（得到 {rc}）")
    finally:
        g["derive_gate"] = real_derive
        vibesec_policy.load_policy = real_load

    # 高風險控制（#407，docs/09 §5）：blocking 之外，Authorization 類（ASVS5-V8.*、Agent 工具越權）也要至少兩個 family。
    # 政策固定為 L2（本 repo 是 L3，L3 會把 agent-tool-overexposure 等升為 blocking，測不到 advisory 這條路徑）
    l2 = (vibesec_policy.Policy(ROOT, risk_tier="L2"), None)

    def one_family(rule_id: str, policy=l2, cfg_=cfg) -> dict:
        """advisory 紀錄、只有一個 family 的一致意見、沒有交人工、沒有裁決 → evaluate 的結果。"""
        r = copy.deepcopy(rec); f = r["findings"][0]
        f.update(rule_id=rule_id, policy_tier="advisory", requires_human=False, ruling_ref=None, validation_status="pending")
        f["opinions"] = [dict(o, verdict="confirm", minority=False) for o in f["opinions"] if o["family"] == f["opinions"][0]["family"]]
        try:
            return evaluate(r, cfg_, controls, None, policy_load=policy)
        except Exception as e:   # 紅燈要是 FAIL、不是崩潰
            return {"errors": [f"例外 {type(e).__name__}: {e}"], "findings": []}

    def authz_record() -> dict:
        """範例紀錄改成 Authorization 類（single-middleware-authz，ASVS5-V8.3）、advisory 的發現。"""
        r = copy.deepcopy(rec); r["findings"][0].update(rule_id="vibesec.g4.single-middleware-authz", policy_tier="advisory")
        return r

    for rid, why in (("vibesec.g4.single-middleware-authz", "Authorization 類（ASVS5-V8.3）"),
                     ("vibesec.g4.supabase-table-without-rls", "Authorization 類（ASVS5-V8.2）"),
                     ("vibesec.g4.agent-tool-overexposure", "Authorization 類（Agent 工具越權，VS-G4-AGENT-TOOL-ALLOWLIST）")):
        if l2[0].tier(rid) != "advisory":
            fails.append(f"測試前提：{rid} 在 L2 是 advisory（得到 {l2[0].tier(rid)}）"); continue
        errs = one_family(rid)["errors"]
        if not any("requires_human 必須為 true" in e and why in e for e in errs):
            fails.append(f"{rid}（advisory、只有一個 family）→ 高風險，requires_human 必須為 true，理由寫明「{why}」（得到 {errs}）")
    # 不是 Authorization 類的 advisory（missing-hitl 是 ASVS5-V2.3）：只有一個 family 照舊可以不交人工
    ev_plain = one_family("vibesec.g4.missing-hitl")
    if ev_plain["errors"] or [f.get("high_risk") for f in ev_plain["findings"]] != [None]:
        fails.append(f"非高風險的 advisory、只有一個 family → 不要求 requires_human、high_risk 為 None"
                     f"（得到 {ev_plain['errors']}、{ev_plain['findings']}）")
    # blocking（L3 下 missing-owner-filter 升為 blocking）：照舊要求，理由是 blocking（先於 Authorization 判斷）
    errs = one_family("vibesec.g4.missing-owner-filter", policy=(vibesec_policy.Policy(ROOT, risk_tier="L3"), None))["errors"]
    if not any("requires_human 必須為 true" in e and "高風險：blocking" in e for e in errs):
        fails.append(f"blocking、只有一個 family → requires_human 必須為 true，理由 blocking（得到 {errs}）")
    # 判斷的理由寫進有效發現（check 子指令逐筆列出，見下方）
    try:
        got = [f.get("high_risk") for f in evaluate(authz_record(), cfg, controls, None, policy_load=l2)["findings"]]
    except Exception as e:   # 紅燈要是 FAIL、不是崩潰
        got = [f"例外 {type(e).__name__}"]
    if got != ["Authorization 類（ASVS5-V8.3）"]:
        fails.append(f"有效發現要帶 high_risk 理由（得到 {got}）")
    # cwe-map 讀不到 → 無法判斷類別，從嚴：任何發現都是高風險（AGENTS.md 規則 2）
    ev_nomap = one_family("vibesec.g4.missing-hitl", cfg_=dict(cfg, rule_controls=None))
    if not any("requires_human 必須為 true" in e and "cwe-map 讀不到" in e for e in ev_nomap["errors"]) \
            or not any("cwe-map" in i for i in ev_nomap.get("incomplete", [])):
        fails.append(f"cwe-map 讀不到 → 從嚴視為高風險（requires_human 必須為 true），並記入 incomplete"
                     f"（得到 {ev_nomap['errors']}、{ev_nomap.get('incomplete')}）")
    # 規則不在 cwe-map（漏登目錄）→ 無法判斷類別，同樣從嚴（以前退回非高風險；AGENTS.md 規則 2、3）
    errs = one_family("vibesec.g4.missing-hitl", cfg_=dict(cfg, rule_controls={}))["errors"]
    if not any("requires_human 必須為 true" in e and "不在 cwe-map" in e for e in errs):
        fails.append(f"規則不在 cwe-map → 從嚴視為高風險，requires_human 必須為 true（得到 {errs}）")
    # check 子指令逐筆列出高風險的理由（審查紀錄的輸出）：本 repo 政策下 single-middleware-authz 是 advisory、V8
    import contextlib, io, tempfile
    r = authz_record()
    with tempfile.TemporaryDirectory() as d:
        rp = pathlib.Path(d, f"{r['commit']}.yaml")
        rp.write_text(yaml.safe_dump(r, allow_unicode=True), encoding="utf-8")
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                main(["check", str(rp), "--no-git"])
        except BaseException as e:   # 紅燈要是 FAIL、不是崩潰
            out.write(f"例外 {type(e).__name__}: {e}")
    want = f"高風險：{r['findings'][0]['id']}（Authorization 類（ASVS5-V8.3）"
    if want not in out.getvalue():
        fails.append(f"check 子指令要逐筆列出高風險的理由（應含「{want}」，得到 {out.getvalue()[-300:]!r}）")
    fails += _findings_out_selftest()
    return fails


def _findings_out_selftest() -> list[str]:
    """gate --findings-out（#318）：寫出有效狀態的審查發現，報告彙整讀這一份、不自己重新評估紀錄。
    find_record 暫時換成回傳固定的紀錄（不碰 reviews/g4/ 與 git）；預期值寫成字面值。"""
    import contextlib, io, tempfile as _tf
    fails: list[str] = []
    cfg = load_cfg(); controls = known_controls()
    rec = _example()
    ev = evaluate(rec, cfg, controls, None)
    fid = rec["findings"][0]["id"]
    ruled = copy.deepcopy(rec)
    ruled["findings"][0].update(ruling_ref=f"rulings/{fid}.yaml", policy_tier="advisory")   # 規則在政策上是 blocking
    ev_ruled = evaluate(ruled, cfg, controls, None, ruling_loader=_ruling_for(ruled))
    if ev_ruled["errors"]:
        fails.append(f"gate --findings-out：測試用的裁決紀錄應通過驗證（{ev_ruled['errors']}）")
    # 有效狀態和紀錄不同：紀錄寫 advisory／pending／requires_human，但政策是 blocking（紀錄不得降級）、裁決 confirm。
    # 直接測 findings_out（紀錄＋有效狀態 → 輸出）：經 CLI 會另外讀 rulings/ 的檔案，那是 ruling_caps 的範圍
    want_ruled = {"gate": "G4", "record": "reviews/g4/y.yaml", "commit": "0123456789abcdef0123456789abcdef01234567", "reason": None,
          "findings": [{"id": "VS-20261005-9f3e2a1c", "rule_id": "vibesec.g4.missing-owner-filter",
                        "title": "GET /users/{id}/notes 未將 id 綁定當前主體", "policy_tier": "blocking", "evidence_grade": "E1",
                        "validation_status": "confirmed", "requires_human": False,
                        "ruling_ref": "rulings/VS-20261005-9f3e2a1c.yaml", "incident_confirmed": False, "high_risk": "blocking",
                        "opinions": rec["findings"][0]["opinions"], "notes": None}]}
    try:
        got_ruled = findings_out(ruled, ev_ruled, "reviews/g4/y.yaml", None)
    except Exception as e:   # 新測試的紅燈要是 FAIL，不是崩潰
        got_ruled = {"例外": f"{type(e).__name__}: {e}"}
    if got_ruled != want_ruled:
        fails.append(f"findings_out（有效狀態和紀錄不同）：得到 {got_ruled}")
    real_find = find_record
    g = globals()
    cases = [
        ("有效紀錄", (rec, ev, "reviews/g4/x.yaml", None),
         {"gate": "G4", "record": "reviews/g4/x.yaml", "commit": "0123456789abcdef0123456789abcdef01234567", "reason": None,
          "findings": [{"id": "VS-20261005-9f3e2a1c", "rule_id": "vibesec.g4.missing-owner-filter",
                        "title": "GET /users/{id}/notes 未將 id 綁定當前主體", "policy_tier": "blocking", "evidence_grade": "E1",
                        "validation_status": "pending", "requires_human": True, "ruling_ref": None,
                        "incident_confirmed": False, "high_risk": "blocking",
                        "opinions": rec["findings"][0]["opinions"], "notes": None}]}),
        ("沒有可用的紀錄", (None, None, None, "沒有紀錄的理由"),
         {"gate": "G4", "record": None, "commit": None, "reason": "沒有紀錄的理由", "findings": []}),
    ]
    try:
        with _tf.TemporaryDirectory() as d:
            sp = pathlib.Path(d, "static.json"); sp.write_text(json.dumps(_static()), encoding="utf-8")
            for label, found, want in cases:
                g["find_record"] = lambda *a, _found=found, **k: _found
                out = pathlib.Path(d, "llm-findings.json")
                out.unlink(missing_ok=True)
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        main(["gate", "--static", str(sp), "--head", "HEAD", "--findings-out", str(out)])
                except SystemExit as e:
                    fails.append(f"gate --findings-out（{label}）：CLI 不接受（SystemExit {e.code}）"); continue
                try:
                    got = json.loads(out.read_text(encoding="utf-8"))
                except (OSError, ValueError) as e:
                    fails.append(f"gate --findings-out（{label}）：沒有寫出可解析的 JSON（{type(e).__name__}）"); continue
                if got != want:
                    diff = {k: (got.get(k), v) for k, v in want.items() if got.get(k) != v}
                    fails.append(f"gate --findings-out（{label}）：不符的欄位（得到, 應為）：{diff}；多出的欄位：{sorted(set(got) - set(want))}")
    finally:
        g["find_record"] = real_find
    return fails


# ------------------------------------------------------------------ CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check"); c.add_argument("record"); c.add_argument("--head", default="HEAD")
    c.add_argument("--base", help="PR base SHA；未提供時只檢查受審範圍檔案在 head 是否未變（不檢查涵蓋）")
    c.add_argument("--no-git", action="store_true")
    g = sub.add_parser("gate"); g.add_argument("--static", required=True); g.add_argument("--head", required=True)
    g.add_argument("--out"); g.add_argument("--comment")   # 退出碼依受信任政策的 mode，沒有 --mode（ADR 0002、#203）
    g.add_argument("--findings-out", help="有效狀態的審查發現（JSON），給報告彙整讀（#318）")
    g.add_argument("--base", help="PR base SHA；有值時檢查紀錄是否由本 PR 新增／修改")
    g.add_argument("--pr-author", default="")
    g.add_argument("--approvers", default="", help="在目前 head SHA 上 approve 的帳號，逗號分隔")
    g.add_argument("--commits", help="GitHub pulls.listCommits 結果的 JSON 檔：commit 的作者／提交者不得自證（#603）")
    x = sub.add_parser("external-trust")
    x.add_argument("--base", required=True); x.add_argument("--head", required=True)
    x.add_argument("--pr-author", required=True)
    x.add_argument("--reviews", required=True, help="GitHub pulls.listReviews 結果的 JSON 檔（無法取得時傳空檔 → 無核准者）")
    x.add_argument("--commits", help="GitHub pulls.listCommits 結果的 JSON 檔：commit 的作者／提交者不得自證（#603）；"
                                     "讀不到 → 無法確認，本 PR 動到的紀錄與裁決一律不可信")
    x.add_argument("--single-maintainer", action="store_true",
                   help="只有一位維護者、無法職責分離：問題改為警告（仍逐筆列出），不使 job 失敗")
    sub.add_parser("selftest")
    a = ap.parse_args(argv)
    cfg = load_cfg(); controls = known_controls()

    if a.cmd == "selftest":
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0

    if a.cmd == "check":
        p = pathlib.Path(a.record)
        ev = evaluate(_yaml(p), cfg, controls, p)
        for e in ev["errors"]: print(f"違規：{e}")
        for i in ev["incomplete"]: print(f"缺口：{i}（紀錄可採用，但閘門不能 pass）")
        for n in ev["family_notes"]: print(f"family：{n}")
        for f in ev["findings"]:
            if f["high_risk"]:
                print(f"高風險：{f['id']}（{f['high_risk']}；需 ≥ {cfg['min_families']} 個 family）")
        if not a.no_git and not ev["errors"]:
            head = _git("rev-parse", a.head).stdout.strip() or a.head
            ok, why = scope_freshness(ev, head, a.base or None, check_coverage=bool(a.base))
            print(("有效：" if ok else "過期：") + why)
        print("check " + ("通過" if not ev["errors"] else "失敗"))
        return 1 if ev["errors"] else 0

    if a.cmd == "external-trust":
        # T（typechange）：一般檔換成 symlink 也是修改（#601）；以前漏掉 T，換成連結的紀錄被當成「沒有變更」
        r = _git("diff", "--name-only", "--diff-filter=AMRT", f"{a.base}...{a.head}", "--", "reviews/g4/external/*.yaml")
        if r.returncode != 0:   # 無法判斷本 PR 動了哪些紀錄 → 不放行（fail closed）
            print(f"::error::無法取得 {a.base[:12]}...{a.head[:12]} 的變更清單：{r.stderr.strip()[-200:]}")
            return 1
        refs = [l.strip() for l in r.stdout.splitlines() if l.strip()]
        links = {ref: link for ref in refs if (link := symlink_in(PROJECT, ref))}
        records: dict[str, dict | None] = {}
        for ref in refs:
            if ref in links:
                continue
            try:
                records[ref] = _yaml(PROJECT / ref)
            except Exception:
                records[ref] = None
        try:
            reviews = json.loads(pathlib.Path(a.reviews).read_text(encoding="utf-8") or "[]")
        except (OSError, json.JSONDecodeError):
            reviews = []   # 取不到 review → 沒有核准者 → 紀錄不可信（fail closed）
        who, who_problem = load_contributors(a.commits)
        approvers = approvers_on_head(reviews if isinstance(reviews, list) else [], a.pr_author, a.head, who)
        problems = [f"{ref}：{links[ref]} 是 symlink，外部紀錄不經連結讀取" for ref in sorted(links)]
        problems += external_trust(records, a.pr_author, approvers, cfg, controls,
                                   contributors=who, contributors_problem=who_problem)
        # 本 PR 改過的裁決：所有外部紀錄（含本 PR 沒動到的）引用到它時，decided_by 也必須在 head 上 approve（#600）。
        # --no-renames 與 T 同 pr-gates 的裁決檢查（改名、換成 symlink 都算修改）
        rr = _git("diff", "--name-only", "--no-renames", "--diff-filter=ACMRT", f"{a.base}...{a.head}", "--", "rulings/*.yaml")
        if rr.returncode != 0:
            print(f"::error::無法取得 {a.base[:12]}...{a.head[:12]} 的裁決變更清單：{rr.stderr.strip()[-200:]}")
            return 1
        changed_rulings = {l.strip() for l in rr.stdout.splitlines() if l.strip()}
        if changed_rulings:
            every: dict[str, dict | None] = {}
            for p in sorted((PROJECT / "reviews/g4/external").glob("*.yaml")):
                rel = p.relative_to(PROJECT).as_posix()
                if symlink_in(PROJECT, rel):
                    continue   # 讀取端不採用 symlink 形式的紀錄（#601）；本 PR 引入的已在上面列為問題
                try:
                    every[rel] = _yaml(p)
                except Exception:
                    every[rel] = None   # 讀取端同樣不採用；本 PR 改過的已在上面列為「無法解析」
            problems += external_ruling_caps(every, changed_rulings, a.pr_author, approvers, _load_ruling,
                                             who, who_problem)
        print(f"本 PR 新增／修改的外部 G4 紀錄 {len(refs)} 份、裁決 {len(changed_rulings)} 份；head {a.head[:12]} 上的非作者核准者：{', '.join(approvers) or '（無）'}")
        level = "warning" if a.single_maintainer else "error"
        for pb in problems:
            print(f"::{level}::{pb}" + ("（單一維護者，無法職責分離，僅警告）" if a.single_maintainer else ""))
        return 1 if problems and not a.single_maintainer else 0

    static = json.loads(pathlib.Path(a.static).read_text(encoding="utf-8"))
    head = _git("rev-parse", a.head).stdout.strip() or a.head
    record, ev, ref, reason = find_record(head, cfg, controls, base=a.base or None)
    trust = []   # CI 的信任問題：紀錄或裁決由本 PR 引入，確認者必須是在目前 head 上 approve 的非作者
    if record is not None:
        changed = record_changed(a.base, head, ref)
        who, who_problem = load_contributors(a.commits)
        cap = trust_cap(changed, record["recorded_by"].get("handle", ""), a.pr_author,
                        [x for x in a.approvers.split(",") if x], who, who_problem)
        if cap and not a.base:
            cap = "無 base 可比對（非 pull_request 事件），無法確認紀錄不是本次變更引入；" + cap
        trust += [cap] if cap else []
        trust += ruling_caps(ev["findings"] if ev else [], lambda ref: record_changed(a.base, head, ref), a.pr_author,
                             [x for x in a.approvers.split(",") if x], _load_ruling, who, who_problem)
    gate, llm_findings = derive_gate(static, record, ev, reason, ref, trust_problems=trust)
    md = comment_markdown(gate, ref, llm_findings)
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(gate, ensure_ascii=False, indent=2), encoding="utf-8")
    if a.comment:
        pathlib.Path(a.comment).write_text(md, encoding="utf-8")
    if a.findings_out:
        pathlib.Path(a.findings_out).write_text(
            json.dumps(findings_out(record, ev, ref, reason), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"G4 {gate['status']}：{gate.get('status_reason')}")
    # 退出碼依受信任政策的 mode（#201；以前取 --mode、預設 shadow）。政策讀不到 → mode 不明 → 視同 enforce（較嚴）
    from vibesec_policy import effective_mode, load_policy
    return gate_exit_code(gate, effective_mode(load_policy(ROOT)[0]))


if __name__ == "__main__":
    sys.exit(main())
