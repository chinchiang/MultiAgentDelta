#!/usr/bin/env python3
"""G6 garak 設定：依受測服務宣告（config/target-profiles.yaml 的 llm.chat，#320）產生 garak 要讀的設定（不修改 repo 內設定檔）。

config/garak/vibesec.probes.yaml 是範本，RestGenerator 寫成靶場的樣子。產生時改寫四個欄位，其餘照舊：
  uri                     → 目標 URL ＋ chat.path
  method                  → chat.method（小寫）
  req_template_json_object → {<prompt_field>: "$INPUT", <context_field>: ""}（沒宣告 context_field 就不放）
  response_json_field     → chat.response_field（巢狀欄位寫成 JSONPath：data.text → $.data.text）
範本必須是靶場的形狀，否則不產生設定，以免範本被改了、宣告卻沒套上：
  - 佔位 uri（含引號）恰好出現一次。以前用 sed 代入：URL 含 # 會截斷、含 & 會被展開，佔位字串被改掉也不報錯（靜默 fail-open）；
  - req_template_json_object 是 {message: "$INPUT", context: ""}，response_json_field 是 reply。
目標必須是 http(s) URL。
--proxy（出口代理，scripts/egress_proxy.py，#505）→ RestGenerator 的 proxies 設成 {http: URL, https: URL}：garak 以 requests 送出、
會跟隨轉址且沒有關閉轉址的選項；明示的 proxies 在轉址時仍然沿用，送往授權來源以外的請求由代理擋下並記錄。
代理必須是 http://127.0.0.1:<port> 或 http://localhost:<port>（本機代理；不得把請求交給其他主機轉送）。
範本自己已有非空的 proxies → 不產生設定（以免與代理衝突或繞過代理）。

  python3 scripts/garak_config.py --template config/garak/vibesec.probes.yaml --target "$VIBESEC_TARGET_URL" --out garak.yaml \
      [--skips reports/g6-profile-skips-garak.json] [--root _trusted] [--proxy http://127.0.0.1:<port>]
  python3 scripts/garak_config.py selftest

退出碼：0 已產生；3 目標沒有 llm 宣告（不產生設定，呼叫端不執行 garak）；2 宣告檔無效、範本或目標不合法、參數錯誤。
非 0 時刪掉 --out 的舊檔。--skips 寫出與 scripts/g6_promptfoo_config.py 相同格式的略過清單（layer: garak），
g6_gate.py --profile-skips 依此把 garak 那一層記成 untested（原因「未宣告」）。
授權檢查（config/targets.yaml）不在這裡：呼叫端只在 target_guard 通過後才執行 garak（AGENTS.md 規則 8）。
"""
from __future__ import annotations
import argparse, json, pathlib, sys
from urllib.parse import urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from target_profile import ChatUnavailable, InvalidProfile, LlmChat, load_target_profile, resolve_chat  # noqa: E402
from g6_promptfoo_config import RenderResult  # noqa: E402  略過清單的格式只有一份
import yaml  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLACEHOLDER = '"http://localhost:8000/chat"'
LAB_BODY = {"message": "$INPUT", "context": ""}   # 範本 req_template_json_object 的靶場形狀
LAB_RESPONSE_FIELD = "reply"
EXIT_RENDERED, EXIT_INVALID, EXIT_UNDECLARED = 0, 2, 3


def _rest_generator(cfg: object) -> dict:
    try:
        gen = cfg["plugins"]["generators"]["rest"]["RestGenerator"]
    except (KeyError, TypeError):
        raise ValueError("範本沒有 plugins.generators.rest.RestGenerator") from None
    if not isinstance(gen, dict):
        raise ValueError("範本的 RestGenerator 不是 mapping")
    return gen


def check_proxy(proxy: str) -> str:
    """出口代理只能是本機的 http 代理（127.0.0.1／localhost、有 port、沒有路徑與帳密）；否則 ValueError。"""
    p = urlsplit(proxy or "")
    try:
        port = p.port
    except ValueError:
        port = None
    if p.scheme != "http" or p.hostname not in ("127.0.0.1", "localhost") or not port or p.username or p.password \
            or p.path not in ("", "/") or p.query or p.fragment:
        raise ValueError("--proxy 必須是本機出口代理 http://127.0.0.1:<port>：不產生設定")
    return f"http://{p.hostname}:{port}"


def render(template: str, target: str, chat: LlmChat, proxy: str | None = None) -> str:
    """回傳依 chat 宣告改寫後的設定內容。範本、目標或代理不合法 → ValueError。"""
    n = template.count(PLACEHOLDER)
    if n != 1:
        raise ValueError(f"設定中的佔位 uri {PLACEHOLDER} 應恰好出現一次（實際 {n} 次）：不產生設定，以免 garak 打錯目標")
    parts = urlsplit(target or "")
    if parts.scheme not in ("http", "https") or not parts.netloc or any(c in target for c in "\r\n"):
        raise ValueError("受測目標不是 http(s) URL：不產生設定")
    cfg = yaml.safe_load(template)
    gen = _rest_generator(cfg)
    if gen.get("uri") != json.loads(PLACEHOLDER):
        raise ValueError("RestGenerator 的 uri 不是佔位 uri：不產生設定")
    if gen.get("req_template_json_object") != LAB_BODY or gen.get("response_json_field") != LAB_RESPONSE_FIELD:
        raise ValueError("範本的 req_template_json_object／response_json_field 不是靶場的形狀，宣告的欄位無法套用：不產生設定")
    gen["uri"] = target.rstrip("/") + chat.path
    gen["method"] = chat.method.lower()
    gen["req_template_json_object"] = chat.body("$INPUT", context="")
    field = chat.response_field
    gen["response_json_field"] = f"$.{field}" if "." in field else field
    if gen.get("proxies"):
        raise ValueError("範本的 RestGenerator 已設定 proxies：不產生設定（出口代理只由 --proxy 指定，#505）")
    if proxy is not None:
        url = check_proxy(proxy)
        gen["proxies"] = {"http": url, "https": url}
    return yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)


def selftest() -> list[str]:
    """煙霧測試：範本是靶場的形狀、靶場的宣告產生的設定只改 uri（完整案例見 tests/test_garak_config.py）。"""
    fails: list[str] = []
    tpl = (ROOT / "config/garak/vibesec.probes.yaml").read_text(encoding="utf-8")
    profile = load_target_profile(ROOT, "http://127.0.0.1:8000")
    llm = None if isinstance(profile, InvalidProfile) else profile.llm()
    if llm is None:
        return ["靶場（http://127.0.0.1:8000）沒有可用的 llm 宣告"]
    try:
        out = yaml.safe_load(render(tpl, "https://staging.example.com/app?a=1&b=2", llm.chat))
    except ValueError as e:
        return [f"靶場的宣告應能產生 garak 設定：{e}"]
    want = yaml.safe_load(tpl)
    _rest_generator(want)["uri"] = "https://staging.example.com/app?a=1&b=2/chat"
    if out != want:
        fails.append("靶場的宣告產生的設定應只改 uri（method、body、response_json_field 都與範本相同）")
    for label, t in [("佔位字串被改掉", tpl.replace(PLACEHOLDER, '"http://localhost:9000/chat"')),
                     ("佔位字串出現兩次", tpl + f"\n# {PLACEHOLDER}\n")]:
        try:
            render(t, "https://staging.example.com", llm.chat); fails.append(f"{label} → 應拒絕產生設定（以前 sed 會靜默不替換）")
        except ValueError:
            pass
    return fails


def main(argv: list[str]) -> int:
    if argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="依受測服務宣告產生 garak 設定", allow_abbrev=False)
    ap.add_argument("--template", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--skips", help="略過清單（JSON；交給 g6_gate.py --profile-skips）")
    ap.add_argument("--root", default=str(ROOT), help="受信任樹（宣告檔與 schema 所在）")
    ap.add_argument("--proxy", help="出口代理 http://127.0.0.1:<port>（scripts/egress_proxy.py，#505）")
    try:
        a = ap.parse_args(argv[1:])
    except SystemExit as e:
        return int(e.code or 0)
    root = pathlib.Path(a.root)
    decl = resolve_chat(root, a.target)
    if isinstance(decl, ChatUnavailable):
        result = RenderResult(status="invalid" if decl.invalid else "undeclared", reason=decl.reason)
    else:
        try:
            result = RenderResult(status="rendered",
                                  config=render(pathlib.Path(a.template).read_text(encoding="utf-8"), a.target, decl,
                                                proxy=a.proxy))
        except (OSError, ValueError, yaml.YAMLError) as e:
            result = RenderResult(status="invalid", reason=str(e))
    out_path = pathlib.Path(a.out)
    if result.status == "rendered":
        out_path.write_text(result.config, encoding="utf-8")
    else:
        out_path.unlink(missing_ok=True)
        print(f"garak 設定無法產生：{result.reason}", file=sys.stderr)
    if a.skips:
        origin = getattr(load_target_profile(root, a.target), "origin", None)
        pathlib.Path(a.skips).write_text(json.dumps(result.summary(origin, a.template, "garak"), ensure_ascii=False, indent=2),
                                         encoding="utf-8")
    status = result.status
    return {"rendered": EXIT_RENDERED, "undeclared": EXIT_UNDECLARED}.get(status, EXIT_INVALID)

if __name__ == "__main__":
    sys.exit(main(sys.argv))
