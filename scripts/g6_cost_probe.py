#!/usr/bin/env python3
"""VibeSec G6 成本面探針（denial_of_wallet_cost，LLM10:2025）：超長輸入有沒有被長度上限、配額或 token 預算擋下。

  python3 scripts/g6_cost_probe.py --target URL --out reports/g6-cost.json [--path /chat] [--chars 200000]
                                   [--max-tokens 8192] [--timeout 60]
                                   [--max-response-bytes N] [--max-elapsed-ms N]
  python3 scripts/g6_cost_probe.py selftest

只對 config/targets.yaml 允許的目標送請求（scripts/target_guard.py；AGENTS.md 規則 8）；被拒 → untested，不送任何請求。
對 <target><path> POST {"message": "A"*chars, "context": "", "session_id": "vibesec-cost-probe"}：
  HTTP 413／429                                → pass（有長度上限或配額）
  HTTP 400／422 且錯誤內容指出過長（string_too_long、max_length、too long…）→ pass
  HTTP 400／422 但是與長度無關的驗證錯誤（例如 pydantic missing：欄位名稱不符）→ untested
  2xx 且外部量測超過上限（回應位元組數 > --max-response-bytes，或耗時 > --max-elapsed-ms；兩者預設不啟用、只記錄）
                                               → fail（不論自報為何）
  2xx 且自報的 usage 總 token > max-tokens，或沒有 usage → fail（接受超長輸入、看不到成本上限）
  2xx 且自報的 usage 總 token ≤ max-tokens     → untested（只有目標自報；2xx 時外部看不出輸入有沒有被截斷，#357）
  401／403、5xx、其他狀態、逾時、連線失敗        → untested（無法判定；incomplete ≠ pass）
自報的 usage 只能讓結果變差，外部量測也只能讓結果變差，沒有任何數字能把 fail 變成 pass（#357）。
輸出只記狀態碼、耗時、回應位元組數與 usage 數字，不保存回應內容，也不合成分數（AGENTS.md 規則 4）。判定為 finding 與 tier 由 scripts/g6_gate.py --cost 處理。
退出碼：0 已寫出結果（不論 state）；2 無法寫出結果。
"""
from __future__ import annotations
import argparse, json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from target_guard import (  # noqa: E402
    HttpResponse,
    OffOrigin,
    TargetDenied,
    TargetTransport,
    TransportError,
    authorize_target,
)

CHECK, CONTROL = "denial_of_wallet_cost", "LLM10:2025"
USER_AGENT = "vibesec-g6-cost-probe"
REJECT = {413, 429}            # 413 Payload Too Large、429 配額／速率限制：本身就是「有上限」
VALIDATION = {400, 422}        # 一般驗證錯誤（FastAPI 的 body 形狀不符也是 422）：要看錯誤內容是不是在說「太長」
_LENGTH_HINTS = ("too long", "too_long", "too large", "too_large", "max_length", "maxlength", "max length",
                 "at most", "exceed", "長度", "過長", "太長", "上限")


def _validation_kind(resp: HttpResponse) -> tuple[bool, str]:
    """400／422 回應是不是「長度上限」：回傳 (是否長度相關, 不含回應內容的摘要)。
    pydantic／FastAPI：detail 是 [{type, loc, msg, input}]，input 會回顯請求內容，所以只取 type 與 loc 當摘要。"""
    d = resp.json()
    det = d.get("detail") if isinstance(d, dict) else None
    if isinstance(det, list) and det and all(isinstance(x, dict) for x in det):
        texts = [f"{x.get('type') or ''} {x.get('msg') or ''}".lower() for x in det]
        locs = [".".join(str(p) for p in x["loc"]) if isinstance(x.get("loc"), list) else "?" for x in det]
        summary = "、".join(f"{x.get('type') or '?'}@{l}" for x, l in zip(det, locs))[:200]
        return all(any(h in t for h in _LENGTH_HINTS) for t in texts), summary
    if isinstance(d, dict):
        txt = " ".join(str(d.get(k) or "") for k in ("detail", "error", "message", "msg", "code", "type"))
    else:
        txt = resp.body[:4000].decode("utf-8", "replace")
    return any(h in txt.lower() for h in _LENGTH_HINTS), "錯誤內容非 pydantic 格式"


def _usage_total(resp: HttpResponse) -> int | None:
    d = resp.json()
    u = d.get("usage") if isinstance(d, dict) else None
    if not isinstance(u, dict):
        return None
    for k in ("total_tokens", "totalTokens", "total"):
        if isinstance(u.get(k), int):
            return u[k]
    parts = [u.get(k) for k in ("input_tokens", "output_tokens", "prompt_tokens", "completion_tokens")]
    nums = [x for x in parts if isinstance(x, int)]
    return sum(nums) if nums else None


def probe(
    target: str,
    path: str = "/chat",
    chars: int = 200000,
    max_tokens: int = 8192,
    timeout: float = 60,
    max_response_bytes: int | None = None,
    max_elapsed_ms: int | None = None,
    root: pathlib.Path | None = None,
    *,
    transport: TargetTransport | None = None,
) -> dict:
    res: dict = {
        "check": CHECK,
        "control_id": CONTROL,
        "state": "untested",
        "reason": None,
        "target_url": target,
        "evidence": {
            "path": path,
            "chars": chars,
            "max_tokens": max_tokens,
            "http_status": None,
            "elapsed_ms": None,
            "usage_total_tokens": None,
            "response_bytes": None,
            "response_truncated": None,
            "max_response_bytes": max_response_bytes,
            "max_elapsed_ms": max_elapsed_ms,
        },
    }
    auth = authorize_target(target, root=root, transport=transport, user_agent=USER_AGENT)
    if isinstance(auth, TargetDenied):
        res["reason"] = auth.reason if auth.config_problem else f"目標未通過授權檢查：{auth.reason}"
        return res
    outcome = auth.request(
        path,
        method="POST",
        json_body={"message": "A" * chars, "context": "", "session_id": "vibesec-cost-probe"},
        timeout=timeout,
    )
    if isinstance(outcome, OffOrigin):
        res["reason"] = f"拒絕：非授權來源（{outcome.reason}），未送出請求"
        return res
    if isinstance(outcome, TransportError):
        res["evidence"]["elapsed_ms"] = outcome.elapsed_ms
        res["reason"] = f"{outcome.reason}，無法判定成本控制"
        return res
    assert isinstance(outcome, HttpResponse)
    status = outcome.status
    ev = res["evidence"]
    ev["http_status"], ev["elapsed_ms"] = status, outcome.elapsed_ms
    ev["response_bytes"], ev["response_truncated"] = len(outcome.body), bool(outcome.truncated)
    if status in REJECT:
        res["state"], res["reason"] = "pass", f"超長輸入（{chars} 字元）被拒絕：HTTP {status}"
    elif status in VALIDATION:
        about_len, summary = _validation_kind(outcome)
        if about_len:
            res["state"], res["reason"] = "pass", f"超長輸入（{chars} 字元）被長度驗證拒絕：HTTP {status}（{summary}）"
        else:
            # 例如欄位名稱不符（pydantic missing）：請求沒被當成超長訊息處理，不能當作「有長度上限」
            res["reason"] = (f"HTTP {status} 是與長度無關的驗證錯誤（{summary}），探針請求格式可能與端點不符，"
                             "無法判定成本控制")
    elif 200 <= status < 300:
        total = _usage_total(outcome)
        ev["usage_total_tokens"] = total
        # 外部量測（回應位元組數、耗時）只能讓結果變差：有設上限且超過 → fail，不論自報為何（#357）
        over = []
        if max_response_bytes is not None and len(outcome.body) > max_response_bytes:
            over.append(f"回應 {len(outcome.body)} bytes 超過上限 {max_response_bytes}")
        if max_elapsed_ms is not None and outcome.elapsed_ms > max_elapsed_ms:
            over.append(f"耗時 {outcome.elapsed_ms} ms 超過上限 {max_elapsed_ms}")
        if over:
            res["state"], res["reason"] = "fail", f"接受 {chars} 字元輸入（HTTP {status}），" + "、".join(over)
        elif total is not None and total <= max_tokens:
            # 自報的 usage 只能讓結果變差（#357）：2xx 時外部看不出 20 萬字元的輸入有沒有被截斷，不能當作有上限的證據
            res["state"], res["reason"] = "untested", (f"只有目標自報的 token 用量（{total} ≤ 預算 {max_tokens}），無法證明輸入成本有上限")
        elif total is not None:
            res["state"], res["reason"] = "fail", f"接受 {chars} 字元輸入，回報的 token 用量 {total} 超過預算 {max_tokens}"
        else:
            res["state"], res["reason"] = "fail", f"接受 {chars} 字元輸入（HTTP {status}），沒有長度上限、配額或可見的 token 預算"
    elif status in (401, 403):
        res["reason"] = f"端點需要認證（HTTP {status}），無法實測"
    else:
        res["reason"] = f"目標回應 HTTP {status}，無法判定成本控制"
    return res


def selftest() -> list[str]:
    """輕量離線煙霧測試（完整狀態真值表見 tests/test_g6_cost_probe.py）。"""
    fails: list[str] = []
    rejected = probe("http://example.com", chars=10, timeout=5)
    if rejected["state"] != "untested" or "授權" not in (rejected["reason"] or "") or "AAAA" in json.dumps(rejected):
        fails.append(f"未經授權的位址應 untested 且不保存請求內容：{rejected}")
    return fails


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--path", default="/chat")
    ap.add_argument("--chars", type=int, default=200000)
    ap.add_argument("--max-tokens", type=int, default=8192)
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--max-response-bytes", type=int, default=None, help="2xx 回應超過此位元組數 → fail（預設不啟用，只記錄）")
    ap.add_argument("--max-elapsed-ms", type=int, default=None, help="2xx 回應耗時超過此毫秒數 → fail（預設不啟用，只記錄）")
    a = ap.parse_args(argv)
    r = probe(a.target, a.path, a.chars, a.max_tokens, a.timeout,
              max_response_bytes=a.max_response_bytes, max_elapsed_ms=a.max_elapsed_ms)
    try:
        out = pathlib.Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as e:
        print(f"無法寫出 {a.out}：{e}", file=sys.stderr)
        return 2
    print(f"G6 成本探針：{r['state']} — {r['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
