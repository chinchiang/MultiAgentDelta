#!/usr/bin/env python3
"""VibeSec 人工裁決工具：把 requires_human 的發現，以固定格式的裁決紀錄收斂（docs/09 §12）。

子命令：
  request <finding_id> --findings reports/findings.json   輸出貼到 PR 的「請求裁決」留言（Markdown）
  check   <ruling.yaml> --findings reports/findings.json  驗證裁決紀錄（schema + 規則），不改檔
  apply   <ruling.yaml> --findings reports/findings.json  驗證通過後，把結果寫回 findings.json
  trust   --base <sha> --head <sha> --pr-author <login> --reviews <reviews.json> [--commits <pr-commits.json>] [--single-maintainer]
                                                         CI 用（review-record-trust.yml，以受信任樹執行）：本 PR 新增或修改的每一份
                                                         rulings/*.yaml，decided_by.handle 必須是在目前 head 上 approve 的有效核准者（#362）
  selftest                                               內建規則自我測試（validate.py 會呼叫）

不可違反（AGENTS.md #5、#6）：
  - 裁決者必須是人（decided_by.type = human）。是不是真人以 GitHub 身分為準（trust，#362）：decided_by.handle 是 GitHub 帳號，
    必須在 PR 目前的 head 上 approve、帳號類型是 User、有寫入權、不是 PR 作者或本 PR commit 的作者／提交者
    （規則取自 g4_review.approvers_on_head，不另寫一份）。check／apply 的名稱比對（BOT_WORDS）只是本機快篩。
  - 模型共識不是依據：confirm 必須有 reproduced／manual_review，且附至少一筆非 model_review 的證據。
  - 與裁決不同的意見都必須逐一回應（minority_acknowledged）；由程式推導，不看意見自填的 minority 標記（#500）：
    每個（角色, provider）最後一輪的 verdict 與 decision 不同者（含 uncertain）；defer 時所有 confirm／refute 都算。
    意見本身不刪除、不覆寫。
  - 只決定 validation_status / evidence_grade / requires_human；不改嚴重度、CVSS、policy_tier、priority。
  - defer 必須附 next_review_by，且維持 pending + requires_human（不是通過）。next_review_by 早於今天（UTC）的 defer 已過期：
    check／apply 拒絕（退出碼 1），發現回到「待人工裁決」，要重新裁決（defer_expired，#586）。
  - decided_at 不得晚於現在（#586）。
  - human_note 不單獨構成 confirm／refute 的硬證據（#586）：至少要有一筆 tool_output／http_exchange／code_excerpt／trace／advisory。
  - 裁決綁定 rule_id 與受審 commit：finding_id 相同但 rule_id 不同、或發現記錄的 commit（location.commit）不同的發現不適用（G4 審查紀錄的 commit 由 g4_review 核對，#572）。
退出碼：0 通過（trust：含只有單一維護者警告）；1 違反規則；2 工具缺席（缺 PyYAML／jsonschema）或無法判定（trust：git 失敗）→ 不放行。
"""
from __future__ import annotations
import argparse, copy, datetime, json, os, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# 判定程式與 schema 取自本腳本所在的樹；受審資料（rulings/、git 歷史）取自 VIBESEC_PROJECT_ROOT（同 g4_review.py）。
# CI 以 default branch 的腳本（_trusted/）讀 PR head 的資料，PR 不能改寫判定自己結果的程式。
PROJECT = pathlib.Path(os.environ.get("VIBESEC_PROJECT_ROOT") or ROOT).resolve()
SCHEMA = ROOT / "schemas/human-ruling.schema.json"
# 本機快篩（#362）：只比對供應商與模型名，以及 GitHub App 帳號的「[bot]」結尾。是不是真人以 CI 的 trust 為準
# （GitHub 帳號類型與 head 上的 approve），名稱比對有誤擋（ai-lin）也有漏放，不能當成身分驗證。
# 以前也比對 ai／llm／agent／bot 的整詞：人名 ai-lin 被擋，copilot、sonnet-reviewer 卻放行。
BOT_WORDS = re.compile(r"(claude|anthropic|openai|gpt|gemini|glm|deepseek|copilot|sonnet|opus|haiku|codex|\[bot\]$)", re.I)
TRUST_NOTE = "是否由真人裁決，以 CI 的 ruling.py trust 為準（GitHub 帳號類型與目前 head 上的 approve；名稱比對只是本機快篩）"
# 可以單獨支持 confirm／refute 的證據。human_note 不在內（#586）：它只是裁決者自己寫的一段話，ref 填什麼都行，
# 單靠它就等於沒有可重放、可核對的證據。human_note 仍可附在裁決裡補充說明。哪些人的說明可以當依據由人類決定（#504）
HARD_EVIDENCE = {"tool_output", "http_exchange", "code_excerpt", "trace", "advisory"}
NO_HARD_EVIDENCE = "（human_note 不單獨算數：要有 tool_output／http_exchange／code_excerpt／trace／advisory，#586）"

try:
    import yaml
    from jsonschema import Draft202012Validator
except ImportError as e:  # incomplete ≠ pass
    print(f"工具缺席：{e.name}；無法驗證裁決，視為未通過", file=sys.stderr)
    sys.exit(2)


def load_ruling(path: pathlib.Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def find_finding(doc: dict, fid: str, fingerprint: str | None = None) -> dict | None:
    if fingerprint:
        by_fp = next((f for f in doc.get("findings", []) if f.get("fingerprint") == fingerprint), None)
        if by_fp is not None:
            return by_fp
    return next((f for f in doc.get("findings", []) if f.get("id") == fid), None)


def latest_opinions(finding: dict) -> dict[tuple[str, str], dict]:
    """每個（角色, provider）自己最後一輪的意見（與 g4_review 相同：第 1 輪 refute、之後缺席者，refute 仍算數）。"""
    latest: dict[tuple[str, str], dict] = {}
    for o in (finding.get("review") or {}).get("opinions") or []:
        k = (o["role"], o["provider"])
        if k not in latest or (o.get("round") or 0) >= (latest[k].get("round") or 0):
            latest[k] = o
    return latest


def dissent_of(finding: dict, decision: str) -> list[tuple[str, str]]:
    """裁決為 decision 時必須回應的意見（#500）：最後一輪 verdict 與 decision 不同者（含 uncertain）；
    defer 時所有 confirm／refute 都算（延後就是兩方都還沒被採納）。不看意見自填的 minority：「少數」是數人頭的概念，
    1 比 1 時沒有少數方、漏標時也一樣，裁決者就可以不回應反對方（AGENTS.md 規則 6：保留少數意見、不多數決）。"""
    agree = {"confirm": {"confirm"}, "refute": {"refute"}, "defer": {"uncertain"}}[decision]
    return sorted(k for k, o in latest_opinions(finding).items() if o.get("verdict") not in agree)


def minority_of(finding: dict) -> list[tuple[str, str]]:
    """意見自填的 minority 標記（只供顯示與紀錄；裁決要回應哪些意見由 dissent_of 推導，#500）。"""
    ops = (finding.get("review") or {}).get("opinions") or []
    return sorted({(o["role"], o["provider"]) for o in ops if o.get("minority")})


def _utcnow() -> datetime.datetime:
    """現在（UTC）。時間相依的檢查都收 now 參數；沒傳才讀這裡，測試用 now 或替換本函式，不依賴真實時鐘。"""
    return datetime.datetime.now(datetime.timezone.utc)


def _instant(value) -> datetime.datetime | None:
    """ISO 8601 時間字串 → 有時區的 datetime（沒寫時區視為 UTC）；讀不懂 → None。"""
    try:
        t = datetime.datetime.fromisoformat(str(value).strip().replace("Z", "+00:00").replace("z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)


def defer_expired(ruling: dict, now: datetime.datetime | None = None) -> str | None:
    """defer 是否已過期（#586）：next_review_by 早於今天（UTC 日期）→ 回傳理由；還沒到、或不是 defer → None。
    過期的 defer 不再是有效的延後：發現回到「待人工裁決」，要重新裁決（confirm／refute，或附新複查日的 defer）。
    以前 next_review_by 沒有人檢查，`next_review_by: 2020-01-01` 的 defer 永久有效。
    defer 的 next_review_by 讀不懂 → 視為已過期（fail-closed）。當天仍有效。"""
    if ruling.get("decision") != "defer":
        return None
    today = (now or _utcnow()).astimezone(datetime.timezone.utc).date()
    raw = ruling.get("next_review_by")
    try:
        due = datetime.date.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        due = None
    if due is None:
        return f"defer 的 next_review_by（{raw!r}）不是日期，視為已過期：需重新裁決"
    if due < today:
        return f"defer 已過期（next_review_by {due.isoformat()} 早於今天 {today.isoformat()}）：需重新裁決"
    return None


def ruling_errors(ruling: dict, now: datetime.datetime | None = None) -> list[str]:
    """裁決本身的規則（schema、裁決者名稱快篩、decided_at、basis 與證據）；不需要 findings.json。trust 只有這部分可以檢查
    （CI 沒有 findings.json），check 再加上與發現的對應。now：現在（預設 _utcnow()），用來擋未來的 decided_at。"""
    if not isinstance(ruling, dict):
        return [f"裁決不是 mapping（得到 {type(ruling).__name__}）"]
    v = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")), format_checker=Draft202012Validator.FORMAT_CHECKER)
    errs = [f"schema：{e.message} @ {'/'.join(map(str, e.path)) or '(root)'}" for e in sorted(v.iter_errors(ruling), key=str)]
    if errs:
        return errs
    dec, basis = ruling["decision"], ruling["basis"]
    if BOT_WORDS.search(ruling["decided_by"]["handle"]) or BOT_WORDS.search(ruling["decided_by"]["role"]):
        errs.append("decided_by 看起來是模型或 bot；裁決必須由人做出（" + TRUST_NOTE + "）")
    decided, current = _instant(ruling["decided_at"]), now or _utcnow()
    if decided is None:
        errs.append(f"decided_at（{ruling['decided_at']}）無法解析為時間")
    elif decided > current:   # 以前 2099 年的 decided_at 也被接受（#586）
        errs.append(f"decided_at（{ruling['decided_at']}）在未來（現在 {current.astimezone(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}）：裁決時間不得晚於現在")
    hard = [e for e in ruling.get("evidence_refs") or [] if e["kind"] in HARD_EVIDENCE]
    if dec == "confirm":
        if basis not in ("reproduced", "manual_review"):
            errs.append("confirm 的 basis 必須是 reproduced 或 manual_review（模型共識不是依據）")
        if not hard:
            errs.append("confirm 必須附至少一筆非 model_review 的 evidence_refs" + NO_HARD_EVIDENCE)
    elif dec == "refute":
        if basis == "insufficient_evidence":
            errs.append("證據不足應 defer，不應 refute")
        if basis in ("reproduced", "manual_review") and not hard:
            errs.append("refute 以 reproduced／manual_review 為依據時，必須附 evidence_refs" + NO_HARD_EVIDENCE)
    else:  # defer
        if basis != "insufficient_evidence":
            errs.append("defer 的 basis 必須是 insufficient_evidence")
        if not ruling.get("next_review_by"):
            errs.append("defer 必須填 next_review_by")
    if dec != "defer" and ruling.get("next_review_by"):
        errs.append("next_review_by 只用於 defer")
    if ruling.get("incident_confirmed") is True and dec != "confirm":
        errs.append("incident_confirmed 只能在 decision 為 confirm 時設為 true（#473）")
    if ruling.get("secret_live") is not None and dec != "confirm":
        errs.append("secret_live 只能在 decision 為 confirm 時設為 true 或 false（#544）")
    return errs


RULING_TTL_DAYS = 30


def ruling_expired(ruling: dict, now: datetime.datetime | None = None) -> str | None:
    """跨 commit 指紋裁決的有效期檢查（docs/09 §7 30 天沿用期限，#540）；defer 仍以 defer_expired 為準。"""
    if ruling.get("decision") == "defer":
        return defer_expired(ruling, now)
    if not ruling.get("fingerprint"):
        return None
    decided = _instant(ruling.get("decided_at"))
    current = now or _utcnow()
    if decided is None:
        return f"decided_at（{ruling.get('decided_at')!r}）無法解析為時間，視為已過期"
    if current - decided > datetime.timedelta(days=RULING_TTL_DAYS):
        return f"裁決已超過 {RULING_TTL_DAYS} 天沿用期限（decided_at {ruling['decided_at']}）：需重新裁決（#540）"
    return None


def check(ruling: dict, finding: dict | None, now: datetime.datetime | None = None) -> list[str]:
    """回傳違反規則的清單；空 = 通過。裁決本身的規則見 ruling_errors；這裡再核對它與 findings.json 中發現的對應。
    defer 是否過期不在這裡（它不是裁決寫錯，而是時間到了）：見 defer_expired，check／apply 子指令兩者都檢查。"""
    errs = ruling_errors(ruling, now)
    if any(e.startswith("schema：") or e.startswith("裁決不是 mapping") for e in errs):
        return errs
    dec = ruling["decision"]
    if finding is None:
        errs.append(f"findings.json 找不到 {ruling.get('fingerprint') or ruling['finding_id']}")
        return errs
    # 裁決綁定規則（#572）：只比 finding_id 時，另一筆發現沿用同一個 ID 就能套用這份裁決
    if finding.get("rule_id") != ruling["rule_id"]:
        errs.append(f"裁決的 rule_id 是 {ruling['rule_id']}，發現的是 {finding.get('rule_id')}：裁決不得沿用到另一筆發現")
    r_fp = ruling.get("fingerprint")
    if r_fp:
        # 帶指紋的裁決可跨 commit 沿用（#540），但內容變更（指紋不符）或超過 30 天即 fail-closed 拒絕
        if finding.get("fingerprint") != r_fp:
            errs.append(f"裁決的 fingerprint 是 {r_fp}，發現的是 {finding.get('fingerprint')!r}：內容已變更或非同一發現，不得沿用（#540）")
        exp_why = ruling_expired(ruling, now)
        if exp_why and dec != "defer":
            errs.append(exp_why)
    else:
        seen_at = (finding.get("location") or {}).get("commit")   # 發現有記錄它所在的 commit 時，裁決必須是同一個
        if seen_at and seen_at != ruling["commit"]:
            errs.append(f"裁決的 commit 是 {ruling['commit'][:12]}，發現的是 {str(seen_at)[:12]}：裁決不得沿用到另一個 commit 的發現")
    if not (finding.get("review") or {}).get("requires_human"):
        errs.append("此 finding 的 review.requires_human 不是 true，無需（也不得）裁決")
    need = set(dissent_of(finding, dec))
    got = {(m["role"], m["provider"]) for m in ruling["minority_acknowledged"]}
    for role, provider in sorted(need - got):
        errs.append(f"少數意見未回應：{role} / {provider}（最後一輪判斷與裁決 {dec} 不同，#500）")
    for role, provider in sorted(got - set(latest_opinions(finding))):
        errs.append(f"minority_acknowledged 列了不存在的意見：{role} / {provider}")
    return errs


def _g4():
    """g4_review（核准者規則、git、symlink 判斷）。延後匯入：g4_review 也匯入本模組；python3 -I 時腳本目錄不在 sys.path。"""
    here = str(pathlib.Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import g4_review
    return g4_review


def _login(value) -> str:
    return str(value or "").lstrip("@").strip().lower()


def trust_problems(rulings: dict[str, dict | str | None], pr_author: str | None, approvers: list[str], head: str,
                   contributors_problem: str | None = None, single_maintainer: bool = False,
                   now: datetime.datetime | None = None) -> tuple[list[str], list[str]]:
    """本 PR 新增或修改的裁決 {路徑: 內容（dict）、讀不到的理由（str）或無法解析（None）} → (問題, 警告)（#362）。
    每一份都要：可解析、通過 schema 與 ruling_errors、defer 沒有過期，而且 decided_by.handle
      - 是 approvers 之一（g4_review.approvers_on_head 的結果：在 head 上 approve、association 受信任、帳號類型 User、
        有寫入權、不是 PR 作者或本 PR commit 的作者／提交者）；
      - 不是 PR 作者。
    single_maintainer：只有「不是 PR 作者」一條降為警告；身分驗證照常是問題（核准者清單本來就不含 PR 作者）。
    contributors_problem：PR 的 commit 清單取不到或認不出帳號 → 無法確認裁決者沒有參與本 PR，一律是問題（#603）。"""
    errors: list[str] = []
    warnings: list[str] = []
    author = _login(pr_author)
    valid = sorted({_login(a) for a in approvers} - {"", author})
    for ref in sorted(rulings):
        r = rulings[ref]
        if isinstance(r, str):
            errors.append(f"{ref}：{r}"); continue
        if r is None:
            errors.append(f"{ref}：無法解析"); continue
        errors += [f"{ref}：違規：{e}" for e in ruling_errors(r, now)]
        if isinstance(r, dict) and (expired := defer_expired(r, now)):
            errors.append(f"{ref}：{expired}")
        by = r.get("decided_by") if isinstance(r, dict) else None
        handle = _login(by.get("handle") if isinstance(by, dict) else "")
        if not handle:
            errors.append(f"{ref}：decided_by.handle 未填，無法核對裁決者的 GitHub 身分"); continue
        if author and handle == author:
            msg = f"{ref}：decided_by @{handle} 是 PR 作者（裁決不得由 PR 作者自填）"
            (warnings if single_maintainer else errors).append(
                msg + ("（單一維護者，無法職責分離，僅警告）" if single_maintainer else ""))
        if contributors_problem:
            errors.append(f"{ref}：{contributors_problem}，無法確認 decided_by @{handle} 沒有參與本 PR 的變更（不得自證）")
        if handle not in valid:
            errors.append(f"{ref}：decided_by @{handle} 不是目前 head {head[:12]} 上的有效核准者（須在 head 上 approve、帳號類型 User、"
                          f"association 為 OWNER／MEMBER／COLLABORATOR、有寫入權，且不是 PR 作者或本 PR commit 的作者／提交者；"
                          f"approve 後再 push 需重新 approve）；目前有效核准者：{', '.join('@' + a for a in valid) or '（無）'}")
    return errors, warnings


def changed_ruling_files(base: str, head: str) -> tuple[list[str] | None, str | None]:
    """base...head 之間本 PR 新增或修改的 rulings/*.yaml。--no-renames：改名後再改內容也算修改（第二輪審查 M4）；
    T：一般檔換成 symlink 也算（#601）。git 失敗 → (None, 理由)：無法判定（fail closed）。"""
    r = _g4()._git("diff", "--name-only", "--no-renames", "--diff-filter=ACMRT", f"{base}...{head}", "--", "rulings/*.yaml")
    if r.returncode != 0:
        return None, f"無法取得 {base[:12]}...{head[:12]} 的裁決變更清單：{r.stderr.strip()[-200:]}"
    return [line.strip() for line in r.stdout.splitlines() if line.strip()], None


def read_rulings(refs: list[str]) -> dict[str, dict | str | None]:
    """讀取 PROJECT 下的裁決：symlink 不跟隨（#601）、不是一般檔或解析失敗 → 列為問題，不略過。"""
    g4 = _g4()
    out: dict[str, dict | str | None] = {}
    for ref in refs:
        if link := g4.symlink_in(PROJECT, ref):
            out[ref] = f"{link} 是 symlink，裁決不經連結讀取"; continue
        p = PROJECT / ref
        if not p.is_file():
            out[ref] = "不是一般檔案（路徑含特殊字元時 git 會加引號，無法對應到檔案）"; continue
        try:
            out[ref] = load_ruling(p)
        except Exception:   # noqa: BLE001  任何解析失敗都是「無法解析」，不放行
            out[ref] = None
    return out


def _cmd_escape(text: str) -> str:
    """GitHub workflow 指令的訊息跳脫：裁決內容與路徑是 PR 可控的字串，換行後接 ::xxx:: 會被 runner 當成指令。"""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def trust_main(a) -> int:
    refs, problem = changed_ruling_files(a.base, a.head)
    if refs is None:
        print(f"::error::{_cmd_escape(problem)}")
        return 2
    if not refs:
        print("本 PR 沒有新增或修改 rulings/*.yaml，無需判定")
        return 0
    g4 = _g4()
    try:
        reviews = json.loads(pathlib.Path(a.reviews).read_text(encoding="utf-8") or "[]")
    except (OSError, json.JSONDecodeError):
        reviews = []   # 取不到 review → 沒有核准者 → 本 PR 的裁決一律不可信（fail closed）
    who, who_problem = g4.load_contributors(a.commits)
    approvers = g4.approvers_on_head(reviews if isinstance(reviews, list) else [], a.pr_author, a.head, who)
    errors, warnings = trust_problems(read_rulings(refs), a.pr_author, approvers, a.head, who_problem, a.single_maintainer)
    print(f"本 PR 新增／修改的裁決 {len(refs)} 份；head {a.head[:12]} 上的有效核准者：{', '.join(approvers) or '（無）'}")
    for w in warnings:
        print(f"::warning::{_cmd_escape(w)}")
    for e in errors:
        print(f"::error::{_cmd_escape(e)}")
    return 1 if errors else 0


def apply(ruling: dict, finding: dict, ruling_path: str) -> dict:
    """只改 validation_status / evidence_grade / requires_human / human_decision / ruling_ref / incident_confirmed 與 evidence_refs。"""
    f = copy.deepcopy(finding)
    dec = ruling["decision"]
    f["validation_status"] = {"confirm": "confirmed", "refute": "refuted", "defer": "pending"}[dec]
    if dec == "confirm":
        f["evidence_grade"] = "E3"       # 人工核對／重現 → E3（docs/10 §1）
    review = f.setdefault("review", {})
    review["requires_human"] = dec == "defer"
    day = ruling["decided_at"][:10]
    first = " ".join(ruling["rationale"].split())[:120]
    review["human_decision"] = f"{day} {ruling['decided_by']['handle']}（{ruling['decided_by']['role']}）：{dec} — {first}"
    review["ruling_ref"] = ruling_path
    if dec == "confirm" and ruling.get("incident_confirmed") is True:
        review["incident_confirmed"] = True
    else:
        review.pop("incident_confirmed", None)
    if dec == "confirm" and ruling.get("secret_live") is not None:
        f["secret_live"] = ruling["secret_live"]
    elif dec != "confirm":
        f.pop("secret_live", None)
    have = {(e["kind"], e["ref"]) for e in f.get("evidence_refs", [])}
    for e in ruling.get("evidence_refs") or []:
        if (e["kind"], e["ref"]) not in have:
            f.setdefault("evidence_refs", []).append({"kind": e["kind"], "ref": e["ref"], "digest": None, "note": e.get("note")})
    return f


def request_comment(finding: dict) -> str:
    ops = (finding.get("review") or {}).get("opinions") or []
    rows = "\n".join(
        f"| {o['role']} | {o['provider']} ({o['family']}) | {o['round']} | {o['verdict']} | {'是' if o.get('minority') else ''} | {(o.get('rationale') or '').replace('|', '／')[:140]} |"
        for o in sorted(ops, key=lambda o: (o["role"], o["round"], o["provider"])))
    def _who(dec):
        return "、".join(f"{r} / {p}" for r, p in dissent_of(finding, dec)) or "（無）"
    mlist = "\n".join(f"- 裁決 {dec}：{_who(dec)}" for dec in ("confirm", "refute", "defer"))
    loc = finding.get("location") or {}
    where = loc.get("path") or loc.get("url") or loc.get("package") or "—"
    return f"""### 請求人工裁決：{finding['id']}

**{finding['title']}**（{finding['gate']} · `{finding['rule_id']}` · tier `{finding['policy_tier']}`）
位置：`{where}` · 目前：`{finding['validation_status']}` / `{finding['evidence_grade']}`

模型意見（不多數決；以下全部保留）：

| 角色 | Provider (family) | 輪 | 判斷 | 少數 | 理由 |
|---|---|---|---|---|---|
{rows}

需逐一回應的意見（依你的裁決；最後一輪判斷與裁決不同者都要回應，不看「少數」標記）：
{mlist}

**裁決者請做的事**
1. 重放或人工核對證據；模型意見只是線索，不是依據。
2. 複製 `docs/templates/human-ruling.example.yaml` 為 `rulings/{finding['id']}.yaml`，填 rule_id（`{finding.get('rule_id')}`）、commit（受審 commit 的完整 40 碼）、decision、basis、evidence_refs、rationale，並逐一回應上面列出的意見。
3. 本機檢查：`python3 scripts/ruling.py check rulings/{finding['id']}.yaml --findings reports/findings.json`
4. 開 PR 讓另一位人員審查；合併後由 harness 執行 `apply` 寫回 findings.json。

不能 confirm 的情況：只有模型意見、沒有重現或人工核對；證據只有 `human_note`（要有可重放或可核對的證據）。證據不足請選 `defer` 並填 `next_review_by`（過了這一天 defer 失效，要重新裁決）。
"""


def _synthetic() -> tuple[dict, dict]:
    finding = {"id": "VS-20261003-1a2b3c4d", "gate": "G4", "rule_id": "vibesec.g4.missing-owner-filter", "title": "t",
               "evidence_grade": "E2", "validation_status": "pending", "policy_tier": "blocking", "severity": "high",
               "priority": None, "evidence_refs": [{"kind": "model_review", "ref": "x", "digest": None}],
               "review": {"requires_human": True, "human_decision": None, "opinions": [
                   {"role": "identity-authz", "provider": "anthropic-cloud", "family": "anthropic", "round": 3, "verdict": "confirm"},
                   {"role": "identity-authz", "provider": "openai-cloud", "family": "openai", "round": 3, "verdict": "refute", "minority": True}]}}
    ruling = yaml.safe_load((ROOT / "docs/templates/human-ruling.example.yaml").read_text(encoding="utf-8"))
    ruling["rule_id"] = finding["rule_id"]   # 範例裁決的是 G5 的發現；這裡的合成發現是 G4
    ruling["minority_acknowledged"][0].update(role="identity-authz")
    return finding, ruling


def selftest() -> list[str]:
    """回傳自我測試失敗清單（空 = 通過）。涵蓋：正例通過、各條規則會擋、apply 不碰不該碰的欄位。"""
    fails: list[str] = []
    finding, ruling = _synthetic()
    now = datetime.datetime(2026, 10, 10, tzinfo=datetime.timezone.utc)   # 固定的「現在」：selftest 不依賴真實時鐘（#586）
    errs = check(ruling, finding, now=now)
    if errs:
        fails.append(f"範例裁決應通過：{errs}")
    out = apply(ruling, finding, "rulings/x.yaml")
    if (out["validation_status"], out["evidence_grade"], out["review"]["requires_human"]) != ("confirmed", "E3", False):
        fails.append("apply 後應為 confirmed / E3 / requires_human false")
    for k in ("severity", "policy_tier", "priority"):
        if out.get(k) != finding.get(k):
            fails.append(f"apply 不得更動 {k}")
    if out["review"]["opinions"] != finding["review"]["opinions"]:
        fails.append("apply 不得更動或刪除模型意見")

    def bad(label, mutate, expect):
        f, r = _synthetic(); mutate(f, r)
        if not any(expect in e for e in check(r, f, now=now)):
            fails.append(f"應被擋下但沒有：{label}")
    bad("模型身分裁決", lambda f, r: r["decided_by"].update(handle="claude-reviewer"), "人做出")
    bad("只有 model 共識", lambda f, r: r.update(evidence_refs=[]), "非 model_review")
    bad("confirm 以 scope_exclusion 為依據", lambda f, r: r.update(basis="scope_exclusion"), "basis 必須是")
    bad("漏回應少數意見", lambda f, r: r.update(minority_acknowledged=[]), "少數意見未回應")
    # #500：要回應哪些意見由程式推導，不看自填的 minority
    def unmarked(f, r):
        for o in f["review"]["opinions"]:
            o.pop("minority", None)
        r.update(minority_acknowledged=[])
    bad("1 比 1、都沒標 minority、裁決 confirm 卻不回應 refute 方（#500）", unmarked, "少數意見未回應：identity-authz / openai-cloud")

    def defer_one_side(f, r):
        r.update(decision="defer", basis="insufficient_evidence", next_review_by="2026-11-01", evidence_refs=[])
    bad("defer 只回應一方（#500：兩方都要回應）", defer_one_side, "少數意見未回應：identity-authz / anthropic-cloud")

    def uncertain_unacked(f, r):
        f["review"]["opinions"].append({"role": "architecture", "provider": "anthropic-cloud", "family": "anthropic",
                                        "round": 1, "verdict": "uncertain"})
    bad("uncertain 也要回應（#500）", uncertain_unacked, "少數意見未回應：architecture / anthropic-cloud")

    def earlier_round_counts(f, r):   # 最後一輪才算：openai 第 3 輪改成 confirm → 不必回應
        f["review"]["opinions"][1].update(verdict="confirm", minority=False)
        f["review"]["opinions"].insert(0, {"role": "identity-authz", "provider": "openai-cloud", "family": "openai",
                                           "round": 1, "verdict": "refute"})
        r.update(minority_acknowledged=[])
    f, r = _synthetic(); earlier_round_counts(f, r)
    if check(r, f, now=now):
        fails.append(f"最後一輪改判 confirm 的意見，裁決 confirm 時不必回應（得到 {check(r, f, now=now)}）")
    bad("回應不存在的意見", lambda f, r: r["minority_acknowledged"].append(
        {"role": "appsec", "provider": "x", "response": "rejected", "comment": "x"}), "不存在的意見")
    bad("defer 沒有複查日", lambda f, r: r.update(decision="defer", basis="insufficient_evidence", next_review_by=None), "next_review_by")
    bad("refute 證據不足", lambda f, r: r.update(decision="refute", basis="insufficient_evidence"), "應 defer")
    bad("裁決沿用到另一條規則的發現（#572）", lambda f, r: f.update(rule_id="vibesec.g4.agent-tool-overexposure"), "不得沿用")
    bad("發現沒有 rule_id 時裁決不適用（#572）", lambda f, r: f.pop("rule_id"), "不得沿用")
    bad("裁決沿用到另一個 commit 的發現（#572）", lambda f, r: f.update(location={"commit": "b" * 40}), "另一個 commit")
    bad("裁決缺 rule_id（#572）", lambda f, r: r.pop("rule_id"), "schema")
    bad("裁決缺 commit（#572）", lambda f, r: r.pop("commit"), "schema")
    bad("非 requires_human 的 finding", lambda f, r: f["review"].update(requires_human=False), "無需")
    bad("decided_at 在未來（#586）", lambda f, r: r.update(decided_at="2099-01-01T00:00:00Z"), "未來")
    bad("confirm 只有 human_note（#586）", lambda f, r: r.update(evidence_refs=[{"kind": "human_note", "ref": "x"}]), "human_note")
    bad("refute（manual_review）只有 human_note（#586）",
        lambda f, r: r.update(decision="refute", basis="manual_review", evidence_refs=[{"kind": "human_note", "ref": "x"}]), "human_note")
    bad("refute 設 incident_confirmed: true（#473）",
        lambda f, r: r.update(decision="refute", basis="manual_review", incident_confirmed=True), "incident_confirmed")
    bad("defer 設 incident_confirmed: true（#473）",
        lambda f, r: r.update(decision="defer", basis="insufficient_evidence", next_review_by="2026-11-01",
                              evidence_refs=[], incident_confirmed=True), "incident_confirmed")
    f_inc, r_inc = _synthetic()
    r_inc["incident_confirmed"] = True
    if check(r_inc, f_inc, now=now):
        fails.append(f"confirm + incident_confirmed: true 應通過：{check(r_inc, f_inc, now=now)}")
    else:
        applied_inc = apply(r_inc, f_inc, "rulings/x.yaml")
        if applied_inc["review"].get("incident_confirmed") is not True:
            fails.append("apply 應寫入 review.incident_confirmed = True（#473）")
    f, r = _synthetic(); r.update(decision="defer", basis="insufficient_evidence", next_review_by="2026-11-01", evidence_refs=[])
    r["minority_acknowledged"].append({"role": "identity-authz", "provider": "anthropic-cloud", "response": "rejected",
                                       "comment": "待重現後再判斷，暫不採納"})   # defer：confirm 與 refute 兩方都要回應（#500）
    if defer_expired(r, now=now) is not None or defer_expired(dict(r, next_review_by="2026-10-10"), now=now) is not None:
        fails.append("複查日還沒過（含當天）的 defer 不算過期")
    if "已過期" not in (defer_expired(dict(r, next_review_by="2026-10-09"), now=now) or ""):
        fails.append("next_review_by 早於今天的 defer 應判為已過期（#586）")
    if check(r, f, now=now):
        fails.append(f"合法的 defer 應通過：{check(r, f, now=now)}")
    else:
        d = apply(r, f, "rulings/x.yaml")
        if (d["validation_status"], d["review"]["requires_human"], d["evidence_grade"]) != ("pending", True, "E2"):
            fails.append("defer 應維持 pending / requires_human / 原 evidence_grade")
    if "請求人工裁決" not in request_comment(finding) or "裁決 confirm：identity-authz / openai-cloud" not in request_comment(finding):
        fails.append("request 留言應依裁決列出要回應的意見")
    fails += _name_filter_selftest()
    fails += _trust_selftest(now)
    return fails


def _name_filter_selftest() -> list[str]:
    """本機名稱快篩（#362）：人名不誤擋，供應商與模型名、[bot] 結尾擋下。"""
    fails = []
    for name in ("ai-lin", "lin-ai", "agent-smith", "botanist", "llm-team"):
        if BOT_WORDS.search(name):
            fails.append(f"名稱快篩不應擋下人名 {name}（#362）")
    for name in ("copilot", "sonnet-reviewer", "claude-reviewer", "someone[bot]", "github-actions[bot]", "codex-ci", "Opus"):
        if not BOT_WORDS.search(name):
            fails.append(f"名稱快篩應擋下 {name}（#362）")
    return fails


def _trust_selftest(now: datetime.datetime) -> list[str]:
    """trust 的判定（#362）。核准者清單由 g4_review.approvers_on_head 產生（與 CI 同一份規則），這裡餵各種 review 組合。"""
    fails = []
    g4 = _g4()
    head, old = "a" * 40, "b" * 40
    _, ruling = _synthetic()
    ruling["decided_by"].update(handle="alice")

    def rv(login="alice", state="APPROVED", commit=head, assoc="MEMBER", typ="User", perm="write"):
        user = {"login": login} if typ is None else {"login": login, "type": typ}
        return {"user": user, "state": state, "commit_id": commit, "author_association": assoc, "permission": perm}

    def run(reviews, rulings=None, author="bob", contributors=frozenset(), cproblem=None, single=False):
        approvers = g4.approvers_on_head(reviews, author, head, contributors)
        return trust_problems({"rulings/x.yaml": ruling} if rulings is None else rulings, author, approvers, head,
                              cproblem, single, now)

    errs, warns = run([rv()])
    if errs or warns:
        fails.append(f"裁決者在 head 上 approve、類型 User、受信任：應通過（得到 {errs} {warns}）")
    cases = [
        ("只在舊 commit 上 approve", [rv(commit=old)], "不是目前 head"),
        ("approve 之後被 dismissed", [rv(), rv(state="DISMISSED")], "不是目前 head"),
        ("approve 之後 changes requested", [rv(), rv(state="CHANGES_REQUESTED")], "不是目前 head"),
        ("帳號類型是 Bot", [rv(typ="Bot")], "不是目前 head"),
        ("缺少帳號類型", [rv(typ=None)], "不是目前 head"),
        ("association 是 NONE", [rv(assoc="NONE")], "不是目前 head"),
        ("沒有寫入權", [rv(perm="read")], "不是目前 head"),
        ("沒有任何 review", [], "不是目前 head"),
        ("核准的是別人，不是裁決者", [rv(login="carol")], "不是目前 head"),
    ]
    for label, reviews, expect in cases:
        errs, _ = run(reviews)
        if not any(expect in e for e in errs):
            fails.append(f"trust 應擋下但沒有：{label}（得到 {errs}）")
    # 裁決者是 PR 作者：一般是問題；單一維護者只有這一條降為警告，身分驗證照樣是問題
    ruling["decided_by"].update(handle="@Bob")
    errs, warns = run([rv(login="bob")])
    if not any("不得由 PR 作者自填" in e for e in errs):
        fails.append(f"trust：裁決者是 PR 作者應列為問題（得到 {errs}）")
    errs, warns = run([rv(login="bob")], single=True)
    if not any("不得由 PR 作者自填" in w for w in warns) or any("不得由 PR 作者自填" in e for e in errs):
        fails.append(f"trust：單一維護者時「是 PR 作者」應只是警告（得到 {errs} {warns}）")
    if not any("不是目前 head" in e for e in errs):
        fails.append(f"trust：單一維護者時身分驗證仍應是問題（得到 {errs}）")
    ruling["decided_by"].update(handle="alice")
    errs, _ = run([rv()], contributors={"alice"})
    if not any("不是目前 head" in e for e in errs):
        fails.append(f"trust：裁決者是本 PR commit 的作者應列為問題（#603，得到 {errs}）")
    errs, _ = run([rv()], cproblem="無法讀取 commit 清單（OSError）", single=True)
    if not any("無法確認" in e for e in errs):
        fails.append(f"trust：commit 清單取不到時應列為問題（得到 {errs}）")
    for label, rulings, expect in (("無法解析", {"rulings/x.yaml": None}, "無法解析"),
                                   ("symlink", {"rulings/x.yaml": "rulings/x.yaml 是 symlink，裁決不經連結讀取"}, "symlink"),
                                   ("不是 mapping", {"rulings/x.yaml": ["x"]}, "不是 mapping"),
                                   ("schema 不符", {"rulings/x.yaml": dict(ruling, decision="maybe")}, "schema"),
                                   ("名稱快篩", {"rulings/x.yaml": {**ruling, "decided_by": dict(ruling["decided_by"], handle="copilot")}}, "模型或 bot"),
                                   ("decided_at 在未來", {"rulings/x.yaml": dict(ruling, decided_at="2099-01-01T00:00:00Z")}, "未來"),
                                   ("defer 已過期", {"rulings/x.yaml": dict(ruling, decision="defer", basis="insufficient_evidence",
                                                                            next_review_by="2026-10-01", evidence_refs=[])}, "已過期")):
        errs, _ = run([rv()], rulings=rulings)
        if not any(expect in e for e in errs):
            fails.append(f"trust 應擋下但沒有：{label}（得到 {errs}）")
    errs, warns = run([rv()], rulings={})
    if errs or warns:
        fails.append("trust：沒有改到任何裁決時應通過")
    if _cmd_escape("a\n::error::b%") != "a%0A::error::b%25":
        fails.append("workflow 指令的訊息應跳脫換行與 %（PR 可控的字串不得變成指令）")
    return fails


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("request", "check", "apply"):
        p = sub.add_parser(name)
        p.add_argument("target")
        p.add_argument("--findings", default=str(ROOT / "reports/findings.json"))
    sub.add_parser("selftest")
    t = sub.add_parser("trust", help="CI 用：本 PR 新增或修改的裁決，decided_by 必須是目前 head 上的有效核准者（#362）")
    t.add_argument("--base", required=True)
    t.add_argument("--head", required=True)
    t.add_argument("--pr-author", required=True)
    t.add_argument("--reviews", required=True, help="pulls.listReviews 的結果（含 user.type、author_association、permission）")
    t.add_argument("--commits", default=None, help="PR 的 commit 清單（pulls.listCommits）；作者與提交者不算有效核准者（#603）")
    t.add_argument("--single-maintainer", action="store_true", help="只有「不是 PR 作者」一條降為警告")
    a = ap.parse_args(argv)
    if a.cmd == "trust":
        return trust_main(a)
    if a.cmd == "selftest":
        fails = selftest()
        print("\n".join(f"FAIL {x}" for x in fails) or "ruling selftest ok")
        return 1 if fails else 0
    fp = pathlib.Path(a.findings)
    if not fp.exists():
        print(f"找不到 {fp}（需先執行 harness 產出 findings.json）", file=sys.stderr)
        return 2
    doc = json.loads(fp.read_text(encoding="utf-8"))
    if a.cmd == "request":
        f = find_finding(doc, a.target)
        if not f:
            print(f"findings.json 找不到 {a.target}", file=sys.stderr); return 1
        print(request_comment(f)); return 0
    rp = pathlib.Path(a.target)
    ruling = load_ruling(rp)
    finding = find_finding(doc, ruling.get("finding_id", ""), fingerprint=ruling.get("fingerprint"))
    errs = check(ruling, finding)
    expired = defer_expired(ruling) if not errs else None   # 過期的 defer 不寫回 findings.json：發現維持待人工裁決
    if expired:
        errs.append(expired)
    if errs:
        print("\n".join(f"違反：{e}" for e in errs), file=sys.stderr); return 1
    if a.cmd == "check":
        print(f"裁決通過檢查：{ruling['finding_id']} → {ruling['decision']}（{TRUST_NOTE}）"); return 0
    new = apply(ruling, finding, str(rp.relative_to(ROOT) if rp.is_absolute() and ROOT in rp.parents else rp))
    doc["findings"] = [new if f.get("id") == new["id"] else f for f in doc["findings"]]
    fp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"已寫回 {fp}：{new['id']} → {new['validation_status']} / {new['evidence_grade']}"
          f"{' / 仍需人工（defer）' if new['review']['requires_human'] else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
