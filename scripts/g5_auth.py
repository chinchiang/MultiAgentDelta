#!/usr/bin/env python3
"""G5 雙帳號動態登入與靜態 JWT 過期檢查（#545）。

用法：
  python3 -I scripts/g5_auth.py --target-url <URL> --out-dir <DIR> [--root <TRUSTED_ROOT>]
  python3 scripts/g5_auth.py selftest

規則：
  1. 若受信任樹 config/target-profiles.yaml 宣告了 auth，且對應登入憑證環境變數存在：
     - password_login：讀 VIBESEC_USER_A / VIBESEC_PASS_A（與 _B），現場呼叫登入端點取得 token。
     - oauth_client_credentials：讀 VIBESEC_CLIENT_ID_A / VIBESEC_CLIENT_SECRET_A（與 _B），現場取得 token。
     - 登入失敗一律 fail-closed（寫出 auth-error，不靜默退回靜態 token）。
  2. 未宣告 auth 或未提供登入憑證時，退回靜態 VIBESEC_TOKEN_A / VIBESEC_TOKEN_B：
     - 若為 JWT 且含 exp，且 exp <= now + 60s → fail-closed（token_expired），不寫出過期 token。
     - 若為非 JWT opaque token → 照常使用並於 auth-notes 註記無法預先檢查 exp。
  3. 絕不把任何憑證或 token 明文印到 stdout / stderr；GitHub Actions 下以 ::add-mask:: 遮罩。
"""
from __future__ import annotations
import argparse, base64, dataclasses, json, os, pathlib, sys, time, urllib.parse, urllib.request

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import target_guard   # noqa: E402
import target_profile  # noqa: E402

DEFAULT_LEEWAY_SECONDS = 60
OPAQUE_TOKEN_NOTE = "靜態 opaque token，無法預先檢查 exp"


@dataclasses.dataclass(frozen=True)
class AuthResult:
    token_a: str | None = None
    token_b: str | None = None
    error_reason: str | None = None
    notes: tuple[str, ...] = ()
    source: str = "none"   # dynamic | static | none


def _b64u_dec(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def check_jwt_expiry(token: str, *, now: float | None = None, leeway_seconds: int = DEFAULT_LEEWAY_SECONDS) -> tuple[str, str | None]:
    """檢查 token 是否為 JWT 及 exp 是否過期：回傳 ('valid'|'expired'|'opaque', reason_or_note)。"""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return "opaque", OPAQUE_TOKEN_NOTE
    try:
        header = json.loads(_b64u_dec(parts[0]).decode("utf-8"))
        payload = json.loads(_b64u_dec(parts[1]).decode("utf-8"))
    except Exception:
        return "opaque", OPAQUE_TOKEN_NOTE
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return "opaque", OPAQUE_TOKEN_NOTE
    exp = payload.get("exp")
    if isinstance(exp, (int, float)) and not isinstance(exp, bool):
        now_ts = time.time() if now is None else float(now)
        if float(exp) <= now_ts + leeway_seconds:
            return "expired", f"token_expired：JWT 已過期或於 {leeway_seconds} 秒內過期（exp={int(exp)}）"
    return "valid", None


def _extract_dotted(data: object, dotted: str) -> str | None:
    cur = data
    for key in dotted.split("."):
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return None
    return cur.strip() if isinstance(cur, str) and cur.strip() else None


def _post_json_or_form(url: str, *, method: str, fmt: str, fields: dict[str, str], timeout: float = 15.0) -> tuple[int | None, str]:
    """只向受信任設定指定的 HTTPS 端點送出，不使用環境代理或跟隨重新導向。"""
    if fmt == "form":
        body = urllib.parse.urlencode(fields).encode("utf-8")
        ctype = "application/x-www-form-urlencoded"
    else:
        body = json.dumps(fields).encode("utf-8")
        ctype = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": ctype, "User-Agent": "vibesec-g5-auth"})
    try:
        client = urllib.request.OpenerDirector()
        client.add_handler(urllib.request.HTTPSHandler())
        with client.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        with e:
            return e.code, ""
    except Exception:
        return None, ""


def _login_once(
    auth_decl: target_profile.AuthDecl,
    target_url: str,
    fields: dict[str, str],
    *,
    root: pathlib.Path,
    transport=None,
) -> tuple[str | None, str | None]:
    """執行單次登入，回傳 (token, error_reason)。絕不回傳密碼或回應原文。"""
    fmt = "form" if auth_decl.kind == "oauth_client_credentials" else auth_decl.format
    method = "POST" if auth_decl.kind == "oauth_client_credentials" else auth_decl.method

    if auth_decl.kind == "oauth_client_credentials" and auth_decl.token_url:
        try:
            url = urllib.parse.urlsplit(auth_decl.token_url)
            if (url.scheme != "https" or not url.hostname or url.username is not None
                    or url.fragment or url.port == 0 or any(c.isspace() for c in auth_decl.token_url)):
                return None, "OAuth 端點必須使用 HTTPS 且不得含帳密或片段"
        except (ValueError, TypeError):
            return None, "OAuth 端點無效"
        if transport is not None:
            status, body = transport(auth_decl.token_url, method, fmt, fields)
        else:
            status, body = _post_json_or_form(auth_decl.token_url, method=method, fmt=fmt, fields=fields)
    else:
        authorized = target_guard.authorize_target(target_url, root=root, transport=transport, user_agent="vibesec-g5-auth")
        if isinstance(authorized, target_guard.TargetDenied):
            return None, f"目標未通過授權檢查（config/targets.yaml）：{authorized.reason}"
        path = auth_decl.path or "/login"
        if fmt == "form":
            outcome = authorized.request(
                path,
                method=method,
                body=urllib.parse.urlencode(fields).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=15.0,
            )
        else:
            outcome = authorized.request(path, method=method, json_body=fields, timeout=15.0)
        if not isinstance(outcome, target_guard.HttpResponse):
            return None, f"登入端點 {path} 請求失敗"
        status, body = outcome.status, outcome.body

    if status is None or not (200 <= status < 300):
        return None, f"登入端點回傳非 2xx（HTTP {status if status is not None else '連線失敗'}）"
    try:
        parsed = json.loads(body)
    except ValueError:
        return None, "登入回應不是合法 JSON"
    tok = _extract_dotted(parsed, auth_decl.token_path)
    if not tok:
        return None, f"登入回應缺少 {auth_decl.token_path} 欄位"
    return tok, None


def acquire_tokens(
    target_url: str,
    profile: target_profile.TargetProfile | target_profile.NoProfile,
    environ: dict[str, str] | os._Environ[str],
    *,
    root: pathlib.Path = ROOT,
    transport=None,
    now: float | None = None,
    leeway_seconds: int = DEFAULT_LEEWAY_SECONDS,
) -> AuthResult:
    """依受測服務宣告與環境變數取得雙帳號 token，並驗證靜態 JWT exp（#545）。"""
    auth_decl = profile.auth() if isinstance(profile, target_profile.TargetProfile) else None
    notes: list[str] = []

    # 1. 動態登入流程（有宣告 auth 且提供動態憑證時優先，失敗 fail-closed 不退回靜態）
    if auth_decl is not None:
        if auth_decl.kind == "password_login":
            u_a, p_a = (environ.get("VIBESEC_USER_A") or "").strip(), (environ.get("VIBESEC_PASS_A") or "").strip()
            u_b, p_b = (environ.get("VIBESEC_USER_B") or "").strip(), (environ.get("VIBESEC_PASS_B") or "").strip()
            has_dyn_a, has_dyn_b = bool(u_a and p_a), bool(u_b and p_b)
            if has_dyn_a or has_dyn_b:
                if not has_dyn_a:
                    return AuthResult(error_reason="動態登入缺少帳號 A 憑證（VIBESEC_USER_A / VIBESEC_PASS_A）", source="dynamic")
                tok_a, err_a = _login_once(
                    auth_decl, target_url,
                    {auth_decl.username_field or "username": u_a, auth_decl.password_field or "password": p_a},
                    root=root, transport=transport,
                )
                if err_a or not tok_a:
                    return AuthResult(error_reason=f"動態登入失敗（帳號 A）：{err_a}", source="dynamic")
                tok_b = None
                if has_dyn_b:
                    tok_b, err_b = _login_once(
                        auth_decl, target_url,
                        {auth_decl.username_field or "username": u_b, auth_decl.password_field or "password": p_b},
                        root=root, transport=transport,
                    )
                    if err_b or not tok_b:
                        return AuthResult(error_reason=f"動態登入失敗（帳號 B）：{err_b}", source="dynamic")
                for label, tok in (("A", tok_a), ("B", tok_b)):
                    if tok:
                        st, msg = check_jwt_expiry(tok, now=now, leeway_seconds=leeway_seconds)
                        if st == "expired":
                            return AuthResult(error_reason=f"動態登入取得之帳號 {label} token 已過期（{msg}）", source="dynamic")
                return AuthResult(token_a=tok_a, token_b=tok_b, notes=tuple(notes), source="dynamic")

        elif auth_decl.kind == "oauth_client_credentials":
            id_a, sec_a = (environ.get("VIBESEC_CLIENT_ID_A") or "").strip(), (environ.get("VIBESEC_CLIENT_SECRET_A") or "").strip()
            id_b, sec_b = (environ.get("VIBESEC_CLIENT_ID_B") or "").strip(), (environ.get("VIBESEC_CLIENT_SECRET_B") or "").strip()
            has_dyn_a, has_dyn_b = bool(id_a and sec_a), bool(id_b and sec_b)
            if has_dyn_a or has_dyn_b:
                if not has_dyn_a:
                    return AuthResult(error_reason="OAuth 動態登入缺少帳號 A 憑證（VIBESEC_CLIENT_ID_A / VIBESEC_CLIENT_SECRET_A）", source="dynamic")
                base_extra: dict[str, str] = {"grant_type": "client_credentials"}
                if auth_decl.scope:
                    base_extra["scope"] = auth_decl.scope
                if auth_decl.audience:
                    base_extra["audience"] = auth_decl.audience
                tok_a, err_a = _login_once(
                    auth_decl, target_url, {**base_extra, "client_id": id_a, "client_secret": sec_a},
                    root=root, transport=transport,
                )
                if err_a or not tok_a:
                    return AuthResult(error_reason=f"OAuth 動態登入失敗（帳號 A）：{err_a}", source="dynamic")
                tok_b = None
                if has_dyn_b:
                    tok_b, err_b = _login_once(
                        auth_decl, target_url, {**base_extra, "client_id": id_b, "client_secret": sec_b},
                        root=root, transport=transport,
                    )
                    if err_b or not tok_b:
                        return AuthResult(error_reason=f"OAuth 動態登入失敗（帳號 B）：{err_b}", source="dynamic")
                for label, tok in (("A", tok_a), ("B", tok_b)):
                    if tok:
                        st, msg = check_jwt_expiry(tok, now=now, leeway_seconds=leeway_seconds)
                        if st == "expired":
                            return AuthResult(error_reason=f"OAuth 動態登入取得之帳號 {label} token 已過期（{msg}）", source="dynamic")
                return AuthResult(token_a=tok_a, token_b=tok_b, notes=tuple(notes), source="dynamic")

    # 2. 後備靜態 token（檢查 JWT exp；已過期直接 fail-closed）
    raw_a = (environ.get("VIBESEC_TOKEN_A") or "").strip() or None
    raw_b = (environ.get("VIBESEC_TOKEN_B") or "").strip() or None
    if not raw_a and not raw_b:
        return AuthResult(source="none")
    for label, tok in (("A", raw_a), ("B", raw_b)):
        if not tok:
            continue
        st, msg = check_jwt_expiry(tok, now=now, leeway_seconds=leeway_seconds)
        if st == "expired":
            return AuthResult(error_reason=f"靜態帳號 {label} {msg}", source="static")
        if st == "opaque" and msg and msg not in notes:
            notes.append(msg)
    return AuthResult(token_a=raw_a, token_b=raw_b, notes=tuple(notes), source="static")


def _write_secret_file(path: pathlib.Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)


def main(argv=None, environ=None) -> int:
    environ = os.environ if environ is None else environ
    if argv is None and sys.argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="G5 雙帳號動態登入與靜態 JWT 過期檢查（#545）")
    ap.add_argument("--target-url", required=True)
    ap.add_argument("--out-dir", required=True, type=pathlib.Path)
    ap.add_argument("--root", type=pathlib.Path, default=ROOT, help="受信任樹根目錄（預設本腳本所屬 repo）")
    a = ap.parse_args(argv)
    a.out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if a.out_dir.is_symlink() or a.out_dir.stat().st_mode & 0o077:
        ap.error("token 目錄必須是私有目錄，不能使用符號連結")

    prof = target_profile.load_target_profile(a.root, a.target_url)
    if isinstance(prof, target_profile.InvalidProfile):
        res = AuthResult(error_reason=f"受測服務宣告無效：{prof.reason}")
    else:
        res = acquire_tokens(a.target_url, prof, environ, root=a.root)

    is_gha = environ.get("GITHUB_ACTIONS") == "true"
    for tok in (res.token_a, res.token_b):
        if tok and is_gha:
            print(f"::add-mask::{tok}")
    _write_secret_file(a.out_dir / "a", res.token_a or "")
    _write_secret_file(a.out_dir / "b", res.token_b or "")
    err_file = a.out_dir / "auth-error"
    if res.error_reason:
        _write_secret_file(err_file, res.error_reason)
    else:
        err_file.unlink(missing_ok=True)
    notes_file = a.out_dir / "auth-notes"
    if res.notes:
        _write_secret_file(notes_file, "\n".join(res.notes))
    else:
        notes_file.unlink(missing_ok=True)

    print(f"has_a={'true' if res.token_a else 'false'}")
    print(f"has_b={'true' if res.token_b else 'false'}")
    print(f"auth_source={res.source}")
    if res.error_reason:
        print(f"auth_error={' '.join(res.error_reason.split())}")
    return 0


def _make_jwt(payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.sig"


def selftest() -> list[str]:
    fails: list[str] = []
    now = 1_700_000_000.0
    st, msg = check_jwt_expiry(_make_jwt({"sub": "a", "exp": int(now - 10)}), now=now)
    if st != "expired" or "token_expired" not in (msg or ""):
        fails.append(f"過期 JWT 應回 expired（得到 {st}, {msg}）")
    st, _ = check_jwt_expiry(_make_jwt({"sub": "a", "exp": int(now + 3600)}), now=now)
    if st != "valid":
        fails.append(f"未過期 JWT 應回 valid（得到 {st}）")
    st, msg = check_jwt_expiry("opaque-static-token", now=now)
    if st != "opaque" or OPAQUE_TOKEN_NOTE not in (msg or ""):
        fails.append(f"opaque token 應回 opaque（得到 {st}, {msg}）")
    return fails


if __name__ == "__main__":
    sys.exit(main())
