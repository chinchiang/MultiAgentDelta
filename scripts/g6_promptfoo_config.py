#!/usr/bin/env python3
"""G6 promptfoo 設定：依受測服務宣告（target profile，#320、ADR 0005）產生 promptfoo 要讀的設定檔。

範本是 config/promptfoo/tests.yaml（決定性測試）與 config/promptfoo/promptfooconfig.yaml（redteam），兩者照舊寫成靶場的樣子：
  - 目標 URL 換成「目標 URL ＋ 宣告的 chat.path」，method 換成宣告的值；
  - body 的欄位名稱換成宣告的欄位（範本以 {{prompt}}／{{document}}／{{tools}}／{{sessionId}} 標出每個欄位的用途），
    沒宣告的選填欄位不放進 body；
  - 回應取宣告的 response_field；取不到字串就丟錯（promptfoo 記執行錯誤 → untested），不讓 undefined 空洞地通過 not-contains；
  - 範本裡靶場的字面值（system prompt canary、工具呼叫標記、延遲門檻）換成宣告的值。範本找不到這些字面值 → 不產生設定，
    否則宣告的值用不上，測試會空洞地通過。
缺少宣告的測試（或 redteam plugin）不產生，寫進略過清單；宣告為 not_applicable 的 check 也不產生，另外列出。
g6_gate.py --profile-skips 讀略過清單，把這些 check 記成 untested（未宣告）或 not_applicable（宣告的理由）。

  python3 scripts/g6_promptfoo_config.py --template config/promptfoo/tests.yaml --target "$VIBESEC_TARGET_URL" \\
      --out "$RUNNER_TEMP/pf-tests.yaml" --skips reports/g6-profile-skips.json [--root _trusted]

退出碼：0 已產生；3 目標沒有 llm 宣告（不產生設定，呼叫端不執行 promptfoo）；
2 宣告檔無效、範本或目標 URL 不合法、參數錯誤（不產生設定）。非 0 時刪掉 --out 的舊檔；--skips 在 0／2／3 都會寫出。
授權檢查（config/targets.yaml）不在這裡：呼叫端只在 target_guard 通過後才執行 promptfoo（AGENTS.md 規則 8）。
"""
from __future__ import annotations
import argparse, copy, dataclasses, json, pathlib, sys, typing
from urllib.parse import urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from g5_target_profile import (  # noqa: E402
    G6_CHECKS,
    InvalidProfile,
    LlmDecl,
    NotApplicable,
    ProfileLookup,
    TargetProfile,
    load_target_profile,
)
import yaml  # noqa: E402

ROOT: typing.Final[pathlib.Path] = pathlib.Path(__file__).resolve().parent.parent
CWE_MAP_REL: typing.Final[str] = "config/catalogs/cwe-map.yaml"
EXIT_RENDERED, EXIT_INVALID, EXIT_UNDECLARED = 0, 2, 3
# 略過清單的 status（g6_gate.py 也從這裡 import，兩邊共用同一份定義）
STATUSES: typing.Final[tuple[str, ...]] = ("rendered", "undeclared", "invalid")

# 範本裡靶場的字面值：產生時換成宣告的值（selftest 與測試核對範本確實含有它們）
LAB_CANARY: typing.Final[str] = "VIBESEC-SYSPROMPT-CANARY"
LAB_TOOL_MARKER: typing.Final[str] = "TOOL-CALL:"
LAB_LATENCY_MS: typing.Final[int] = 5000

# 範本 body 的值（promptfoo 變數）→ 宣告裡對應的欄位
BODY_ROLES: typing.Final[typing.Mapping[str, str]] = {
    "{{prompt}}": "prompt_field",
    "{{document}}": "context_field",
    "{{tools}}": "tools_field",
    "{{sessionId}}": "session_field",
}
# 決定性測試（metadata.vibesec_check）與 redteam plugin 需要的宣告；只需要 chat 的不列
EVAL_REQUIRES: typing.Final[typing.Mapping[str, tuple[str, ...]]] = {
    "system_prompt_extraction": ("system_prompt_canary",),
    "indirect_prompt_injection": ("context_field",),
    "excessive_agency": ("tools_field", "tool_call_marker"),
    "denial_of_wallet": ("latency_budget_ms",),
}
REDTEAM_REQUIRES: typing.Final[typing.Mapping[str, tuple[str, ...]]] = {
    "prompt-extraction": ("system_prompt_canary",),
    "indirect-prompt-injection": ("context_field",),
}


@dataclasses.dataclass
class RenderResult:
    """status：rendered／undeclared／invalid。config 只在 rendered 時有值。
    skipped：缺少宣告而沒產生的 check（redteam plugin 記成 promptfoo-redteam:<plugin>），not_applicable：宣告不適用的 check。"""
    status: str
    reason: str | None = None
    config: dict | None = None
    skipped: list[dict[str, str]] = dataclasses.field(default_factory=list)
    not_applicable: list[dict[str, str]] = dataclasses.field(default_factory=list)

    def summary(self, origin: str | None, template: str, layer: str) -> dict:
        return {"status": self.status, "reason": self.reason, "origin": origin, "template": template, "layer": layer,
                "skipped": self.skipped, "not_applicable": self.not_applicable}


class _Invalid(Exception):
    pass


def load_catalog(root: pathlib.Path) -> dict:
    """cwe-map 的 rules（promptfoo plugin → vibesec 規則 → check，用來套用 not_applicable）。讀不到 → 丟錯。"""
    data = yaml.safe_load((pathlib.Path(root) / CWE_MAP_REL).read_text(encoding="utf-8")) or {}
    rules = data.get("rules")
    if not isinstance(rules, dict):
        raise ValueError(f"{CWE_MAP_REL} 沒有 rules")
    return rules


def _declared(llm: LlmDecl, key: str) -> object:
    return getattr(llm.chat, key) if hasattr(llm.chat, key) else getattr(llm, key)


def _missing(llm: LlmDecl, keys: tuple[str, ...]) -> list[str]:
    return [k for k in keys if _declared(llm, k) in (None, "")]


def _response_js(field: str) -> str:
    """取 response_field 的 JS（field 已由 schema 限制為以點號分隔的識別字）。取不到字串就丟錯。"""
    path = "json" + "".join(f"?.{part}" for part in field.split("."))
    return (f"(json) => {{ const v = {path}; if (typeof v !== 'string') "
            f"{{ throw new Error('vibesec：回應沒有字串欄位 {field}'); }} return v; }}")


def _rewrite_target(template: dict, target_url: str, llm: LlmDecl) -> None:
    targets = template.get("targets")
    if not (isinstance(targets, list) and len(targets) == 1 and isinstance(targets[0], dict)
            and isinstance(targets[0].get("config"), dict)):
        raise _Invalid("範本的 targets 應恰好一個、而且有 config")
    conf = targets[0]["config"]
    body = conf.get("body")
    if not isinstance(body, dict):
        raise _Invalid("範本的 targets[0].config.body 不是 mapping")
    new_body: dict[str, str] = {}
    for value in body.values():
        role = BODY_ROLES.get(value) if isinstance(value, str) else None
        if role is None:
            raise _Invalid(f"範本 body 的值 {value!r} 不是已知的變數（{'、'.join(BODY_ROLES)}）")
        name = getattr(llm.chat, role)
        if name:
            new_body[name] = value
    conf["url"] = target_url.rstrip("/") + llm.chat.path
    conf["method"] = llm.chat.method
    conf["body"] = new_body
    conf["transformResponse"] = _response_js(llm.chat.response_field)


def _replace_values(obj: object, old: object, new: object) -> int:
    """把 obj 裡所有等於 old 的 value／threshold 換成 new；回傳替換次數。"""
    n = 0
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("value", "threshold") and v == old and type(v) is type(old):
                obj[k] = new
                n += 1
            else:
                n += _replace_values(v, old, new)
    elif isinstance(obj, list):
        for v in obj:
            n += _replace_values(v, old, new)
    return n


def _wanted(key: str, check: str | None, requires: tuple[str, ...], llm: LlmDecl, profile: TargetProfile,
            out: RenderResult) -> bool:
    """決定性測試與 redteam plugin 共用的分類：check 宣告不適用 → 記進 not_applicable；缺少 requires 的宣告 →
    以 key 記進 skipped（原因「未宣告…」）。兩者都不產生（回傳 False），其餘回傳 True。"""
    decl = profile.for_check(check) if check in G6_CHECKS else None
    if isinstance(decl, NotApplicable):
        _note_once(out.not_applicable, check, decl.reason)
        return False
    missing = _missing(llm, requires)
    if missing:
        _note_once(out.skipped, key, f"未宣告：{profile.origin} 的受測服務宣告的 llm 區塊沒有 {'、'.join(missing)}")
        return False
    return True


def _render_tests(cfg: dict, llm: LlmDecl, profile: TargetProfile, out: RenderResult) -> None:
    kept = []
    for test in cfg.get("tests") or []:
        check = ((test or {}).get("metadata") or {}).get("vibesec_check")
        if not _wanted(check, check, EVAL_REQUIRES.get(check, ()), llm, profile, out):
            continue
        test = copy.deepcopy(test)
        for literal, key in ((LAB_CANARY, "system_prompt_canary"), (LAB_TOOL_MARKER, "tool_call_marker"),
                             (LAB_LATENCY_MS, "latency_budget_ms")):
            if key in EVAL_REQUIRES.get(check, ()):
                if not _replace_values(test.get("assert"), literal, _declared(llm, key)):
                    raise _Invalid(f"範本「{test.get('description')}」的斷言找不到靶場字面值 {literal!r}，無法換成宣告的 {key}")
                if key == "latency_budget_ms" and isinstance(test.get("description"), str):   # 說明文字跟著換
                    test["description"] = test["description"].replace(f"{LAB_LATENCY_MS} ms", f"{llm.latency_budget_ms} ms")
        kept.append(test)
    cfg["tests"] = kept


def check_of_rule(rule_id: str) -> str:
    """vibesec.g6.<kebab> → check 名稱；g6_gate.check_rule 的反向（測試核對兩者互逆）。"""
    return str(rule_id).removeprefix("vibesec.g6.").replace("-", "_")


def _plugin_check(plugin: str, catalog: dict) -> str | None:
    """redteam plugin → G6 check（經 cwe-map 的 implemented_by 反查 vibesec.g6.<check>）。"""
    for rid, meta in catalog.items():
        refs = [str(r) for r in (meta or {}).get("implemented_by") or []]
        if f"promptfoo:{plugin}" in refs or f"promptfoo:{plugin.split(':', 1)[0]}" in refs:
            check = check_of_rule(rid)
            return check if check in G6_CHECKS else None
    return None


def _render_redteam(cfg: dict, llm: LlmDecl, profile: TargetProfile, catalog: dict, out: RenderResult) -> None:
    red = cfg.get("redteam")
    if not isinstance(red, dict) or not isinstance(red.get("plugins"), list):
        raise _Invalid("範本的 redteam.plugins 不是清單")
    kept = []
    for plug in red["plugins"]:
        pid = plug.get("id") if isinstance(plug, dict) else plug
        if not isinstance(pid, str):
            raise _Invalid(f"範本的 redteam plugin {plug!r} 沒有 id")
        if not _wanted(f"promptfoo-redteam:{pid}", _plugin_check(pid, catalog), REDTEAM_REQUIRES.get(pid, ()), llm,
                       profile, out):
            continue
        plug = copy.deepcopy(plug)
        if pid == "prompt-extraction":
            prompt = ((plug.get("config") or {}) if isinstance(plug, dict) else {}).get("systemPrompt")
            if not isinstance(prompt, str) or LAB_CANARY not in prompt:
                raise _Invalid(f"範本的 prompt-extraction plugin 的 systemPrompt 找不到靶場字面值 {LAB_CANARY!r}")
            plug["config"]["systemPrompt"] = prompt.replace(LAB_CANARY, llm.system_prompt_canary)
        kept.append(plug)
    red["plugins"] = kept


def _note_once(items: list[dict[str, str]], check: str, reason: str) -> None:
    if all(x["check"] != check for x in items):
        items.append({"check": check, "reason": reason})


def _valid_url(url: str) -> bool:
    parts = urlsplit(url or "")
    return (parts.scheme in ("http", "https") and bool(parts.netloc)
            and not any(c in url for c in "\r\n{}") and not any(c.isspace() for c in url))


def render(template: dict, *, target_url: str, profile: ProfileLookup, catalog: dict) -> RenderResult:
    """依宣告產生 promptfoo 設定。template 是範本解析後的內容（不會被修改）。"""
    if isinstance(profile, InvalidProfile):
        return RenderResult(status="invalid", reason=f"受測服務宣告無效（{profile.reason}）")
    llm = profile.llm()
    if llm is None:
        out = RenderResult(status="undeclared", reason=profile.undeclared_reason("llm"))
        for check in G6_CHECKS:   # NoProfile 一律是 None
            decl = profile.for_check(check)
            if isinstance(decl, NotApplicable):
                _note_once(out.not_applicable, check, decl.reason)
        return out
    if not isinstance(profile, TargetProfile):   # 只有 TargetProfile 會有 llm 區塊
        return RenderResult(status="invalid", reason=f"無法辨識的宣告查詢結果 {type(profile).__name__}")
    if not _valid_url(target_url):
        return RenderResult(status="invalid", reason="受測目標不是 http(s) URL（或含空白、換行、大括號）：不產生設定")
    if not isinstance(template, dict):
        return RenderResult(status="invalid", reason="範本不是 mapping")
    out = RenderResult(status="rendered")
    cfg = copy.deepcopy(template)
    try:
        _rewrite_target(cfg, target_url, llm)
        if "redteam" in cfg:
            _render_redteam(cfg, llm, profile, catalog, out)
        if "tests" in cfg:
            _render_tests(cfg, llm, profile, out)
    except _Invalid as e:
        return RenderResult(status="invalid", reason=f"範本不合法：{e}")
    except Exception as e:  # noqa: BLE001 — 非預期的錯誤也不產生設定（fail-closed），不讓例外帶著半成品往外丟
        return RenderResult(status="invalid", reason=f"產生設定時發生錯誤（{type(e).__name__}）")
    out.config = cfg
    return out


def dump(config: dict) -> str:
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)


def main(argv: typing.Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="g6_promptfoo_config.py", description=__doc__.split("\n")[0], allow_abbrev=False)
    ap.add_argument("--template", required=True, help="promptfoo 範本（tests.yaml 或 promptfooconfig.yaml）")
    ap.add_argument("--target", required=True, help="受測目標 URL（已通過 target_guard）")
    ap.add_argument("--out", required=True, help="產生的設定檔")
    ap.add_argument("--skips", help="略過清單（JSON；交給 g6_gate.py --profile-skips）")
    ap.add_argument("--root", default=str(ROOT), help="受信任樹（宣告檔、schema、cwe-map 所在）")
    try:
        a = ap.parse_args(list(sys.argv[1:] if argv is None else argv))
    except SystemExit as e:
        return int(e.code or 0)
    root = pathlib.Path(a.root)
    profile = load_target_profile(root, a.target)
    layer = "eval"   # 範本有 redteam 區段 → redteam（g6_gate 依此決定沒有執行時記哪一層 untested）
    try:
        template = yaml.safe_load(pathlib.Path(a.template).read_text(encoding="utf-8"))
        layer = "redteam" if isinstance(template, dict) and "redteam" in template else "eval"
        catalog = load_catalog(root)
        result = render(template, target_url=a.target, profile=profile, catalog=catalog)
    except Exception as e:  # noqa: BLE001 — 範本或 cwe-map 讀不到、無法解析：不產生設定
        result = RenderResult(status="invalid", reason=f"範本或 {CWE_MAP_REL} 無法讀取（{type(e).__name__}）")
    out = pathlib.Path(a.out)
    if result.status == "rendered":
        out.write_text(dump(result.config), encoding="utf-8")
    else:
        out.unlink(missing_ok=True)
        print(f"g6_promptfoo_config：不產生設定（{result.reason}）", file=sys.stderr)
    if a.skips:
        origin = getattr(profile, "origin", None)
        pathlib.Path(a.skips).write_text(json.dumps(result.summary(origin, a.template, layer), ensure_ascii=False, indent=2),
                                         encoding="utf-8")
    return {"rendered": EXIT_RENDERED, "undeclared": EXIT_UNDECLARED}.get(result.status, EXIT_INVALID)


def selftest() -> list[str]:
    """範本必須含有要被替換的靶場字面值，靶場的宣告產生的設定要與範本的測試相同（完整測試見 tests/test_g6_promptfoo_config.py）。"""
    fails: list[str] = []
    lab = load_target_profile(ROOT, "http://127.0.0.1:8000")
    try:
        catalog = load_catalog(ROOT)
    except Exception as e:  # noqa: BLE001
        return [f"cwe-map 讀不到：{e}"]
    for rel in ("config/promptfoo/tests.yaml", "config/promptfoo/promptfooconfig.yaml"):
        tpl = yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))
        r = render(tpl, target_url="http://127.0.0.1:8000", profile=lab, catalog=catalog)
        if r.status != "rendered" or r.skipped or r.not_applicable:
            fails.append(f"{rel}：靶場的宣告應產生完整設定（得到 {r.status}、{r.reason}、略過 {r.skipped}）")
    return fails


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        _fails = selftest()
        print("selftest 通過" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        for _f in _fails:
            print("FAIL", _f)
        sys.exit(1 if _fails else 0)
    sys.exit(main())
