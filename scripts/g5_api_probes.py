#!/usr/bin/env python3
"""VibeSec G5 api-probes：雙帳號 BOLA／JWT／SSRF／設定外溢／rate-limit 等黑箱探針（docs/06）。

核心邏輯收斂於無全域狀態、無環境變數與檔案副作用的純值入口：
  outcome = run_probes(G5Request(...), transport=...)

命令列薄殼讀取環境變數（VIBESEC_TARGET_URL、VIBESEC_CONFIG、VIBESEC_TOKEN_DIR、HAS_A、HAS_B）與選用的
reports/g5-zap.json，呼叫 run_probes 後寫出 reports/g5-api-probes.sarif（或刪除舊檔）與 reports/g5-gate.json。
mode 與規則政策 tier 唯一取自受信任樹政策（ADR 0002）；所有 HTTP 請求經 target_guard.authorize_target 發送（AGENTS.md 規則 8）。
"""
from __future__ import annotations
import argparse, base64, collections, contextlib, dataclasses, datetime, email.utils, hashlib, hmac, json, os, pathlib, re, secrets, sys, time, types, typing, urllib.parse

# 自身所在的 scripts/ 放到 path 最前，不論 cwd 或 python3 -I 都能 import 同層模組
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import g5_auth  # noqa: E402
import gate_result  # noqa: E402
from target_guard import (  # noqa: E402
    AuthorizedTarget,
    HttpResponse,
    OffOrigin,
    TargetDenied,
    TargetTransport,
    TransportError,
    authorize_target,
)
from vibesec_policy import Policy, effective_mode, load_policy  # noqa: E402
from target_profile import (  # noqa: E402
    BolaResource,
    InvalidProfile,
    LoginEndpoint,
    NoProfile,
    NotApplicable,
    ProfileLookup,
    SsrfCandidate,
    TargetProfile,
    load_target_profile,
)
import yaml  # noqa: E402

DEFAULT_ROOT: typing.Final[pathlib.Path] = pathlib.Path(__file__).resolve().parent.parent
TOOL_NAME, TOOL_VERSION = "vibesec-g5-api-probes", "1.0.0"
USER_AGENT: typing.Final[str] = "vibesec-g5-probes"
SARIF_REF: typing.Final[str] = "reports/g5-api-probes.sarif"
SARIF_LOCATION_URI: typing.Final[str] = ".github/workflows/staging-blackbox.yml"

# rate_limit 送出的帳號固定是這個名稱、密碼每次隨機：宣告裡不放任何真實帳密（#319）
RATE_LIMIT_PROBE_USER: typing.Final[str] = "vibesec-probe"
RATE_LIMIT_ATTEMPTS: typing.Final[int] = 25
# rate_limit_llm（#447）：硬上限與冷卻上限寫在受信任程式中，宣告不得調整
LLM_RATE_LIMIT_MAX_ATTEMPTS: typing.Final[int] = 30
LLM_RATE_LIMIT_MAX_COOLDOWN_SECONDS: typing.Final[int] = 120
LLM_RATE_LIMIT_PROMPT: typing.Final[str] = "hi"
# debug_stacktrace 對每條 api_path POST 的型別混淆 JSON
STACKTRACE_PROBE_BODY: typing.Final[typing.Mapping[str, int]] = types.MappingProxyType(
    {"query": 0, "message": 0, "input": 0, "id": 0})
# SPA catch-all 基準判定（#353）
SPA_HTML_TYPES: typing.Final[frozenset[str]] = frozenset({"text/html", "application/xhtml+xml"})
SPA_CATCHALL_REASON: typing.Final[str] = "目標回傳 SPA catch-all HTML（與不存在路徑基準相同），無法判定"


def _is_html_content_type(content_type: str | None) -> bool:
    media = (content_type or "").split(";", 1)[0].strip().lower()
    return media in SPA_HTML_TYPES


def _normalized_body_hash(body: str | None, path: str) -> str:
    """移除本次請求路徑後的正規化 body SHA-256（#353）。"""
    norm = (body or "").replace(path, "")
    base_path = path.split("?", 1)[0]
    if base_path and base_path != path:
        norm = norm.replace(base_path, "")
    return hashlib.sha256(norm.encode("utf-8", "replace")).hexdigest()


# 逐條路徑檢查採計的狀態碼（#492）：只有這些回應代表輸入到達了 handler，可以當成「沒有命中」的證據
def CORS_COUNTED(st: int) -> bool:   # noqa: N802
    return 200 <= st < 300


def STACKTRACE_COUNTED(st: int) -> bool:   # noqa: N802
    # 500 代表輸入進了應用程式、在處理時出錯：這正是 stack trace 會外洩的地方，乾淨的 500 是「沒有外洩」的直接證據。
    # 501–599（閘道錯誤、過載、未實作）可能來自代理或在到達 handler 之前就回了，不採計
    return 200 <= st < 300 or st in (400, 422, 500)


# 探針的 check（同 vibesec.yaml gates.g5_dast_api.checks，selftest 核對）；政策檔讀不到時與 ZAP 掃描一起記 untested
CHECKS: typing.Final[tuple[str, ...]] = (
    "bola_idor",
    "jwt_alg_none",
    "jwt_alg_confusion",
    "ssrf_metadata",
    "swagger_exposed",
    "graphql_introspection",
    "debug_stacktrace",
    "rate_limit",
    "rate_limit_llm",
    "session_check",
    "cors_reflect_origin",
)
ZAP_SCANS: typing.Final[tuple[str, ...]] = ("zap_api_scan", "zap_baseline")
# 正常路徑的 coverage 順序＝探針的執行順序；與 CHECKS＋ZAP_SCANS 是同一組控制（#184 決定 5）
EXEC_ORDER: typing.Final[tuple[str, ...]] = (
    "swagger_exposed",
    "graphql_introspection",
    "cors_reflect_origin",
    "debug_stacktrace",
    "jwt_alg_none",
    "jwt_alg_confusion",
    "bola_idor",
    "ssrf_metadata",
    "session_check",
    "rate_limit",
    "rate_limit_llm",
    *ZAP_SCANS,
)
RULE_CONTROL: typing.Final[typing.Mapping[str, str]] = types.MappingProxyType(
    {
        "vibesec.g5.bola-cross-account": "bola_idor",
        "vibesec.g5.jwt-alg-none": "jwt_alg_none",
        "vibesec.g5.jwt-alg-confusion": "jwt_alg_confusion",
        "vibesec.g5.ssrf-metadata": "ssrf_metadata",
        "vibesec.g5.ssrf-internal-fetch": "ssrf_metadata",
        "vibesec.g5.swagger-exposed": "swagger_exposed",
        "vibesec.g5.graphql-introspection": "graphql_introspection",
        "vibesec.g5.debug-stacktrace": "debug_stacktrace",
        "vibesec.g5.missing-rate-limit": "rate_limit",
        "vibesec.g5.missing-session-check": "session_check",
        "vibesec.g5.cors-reflect-origin": "cors_reflect_origin",
    }
)
_VALID_COV_STATES: typing.Final[frozenset[str]] = frozenset({"pass", "fail", "untested", "not_applicable"})
_VALID_TIERS: typing.Final[frozenset[str]] = frozenset({"blocking", "advisory"})


@dataclasses.dataclass(frozen=True)
class ProbeTokens:
    token_a: str | None = None
    token_b: str | None = None
    auth_error: str | None = None
    auth_notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        norm_a = self.token_a.strip() if isinstance(self.token_a, str) else ""
        norm_b = self.token_b.strip() if isinstance(self.token_b, str) else ""
        norm_err = self.auth_error.strip() if isinstance(self.auth_error, str) else ""
        object.__setattr__(self, "token_a", norm_a or None)
        object.__setattr__(self, "token_b", norm_b or None)
        object.__setattr__(self, "auth_error", norm_err or None)
        object.__setattr__(self, "auth_notes", tuple(str(n).strip() for n in (self.auth_notes or ()) if str(n).strip()))

    @property
    def has_a(self) -> bool:
        return self.token_a is not None

    @property
    def has_b(self) -> bool:
        return self.token_b is not None


@dataclasses.dataclass(frozen=True)
class ZapUnavailable:
    reason: str


@dataclasses.dataclass(frozen=True)
class G5Request:
    target_url: str | None
    policy_root: pathlib.Path = DEFAULT_ROOT
    tokens: ProbeTokens = dataclasses.field(default_factory=ProbeTokens)
    zap: typing.Mapping[str, typing.Any] | ZapUnavailable | None = None
    sarif_ref: str = SARIF_REF
    started_at: datetime.datetime | None = None
    # 受測服務宣告（#319）：None → 依 target_url 的 origin 從 policy_root 的 config/target-profiles.yaml 查；
    # 明確傳入時直接採用、不再比對 origin（run_evals 在隨機埠啟動靶場，傳入靶場那筆宣告）
    profile: ProfileLookup | None = None


@dataclasses.dataclass(frozen=True)
class G5Finding:
    rule_id: str
    policy_tier: str
    level: str
    message: str
    source: str


@dataclasses.dataclass(frozen=True)
class G5Outcome:
    gate: dict[str, typing.Any]
    sarif: dict[str, typing.Any] | None
    findings: tuple[G5Finding, ...]
    coverage: typing.Mapping[str, str]

    def control(self, control_id: str) -> dict[str, typing.Any] | None:
        for item in self.gate.get("coverage") or ():
            if item.get("control_id") == control_id:
                return item
        return None


def iso(dt: datetime.datetime) -> str:
    return dt.replace(microsecond=0).isoformat()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_uint(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def _spki_pem(n: int, e: int) -> bytes:
    rsa_oid = bytes.fromhex("300d06092a864886f70d0101010500")          # AlgorithmIdentifier: rsaEncryption + NULL
    pub_seq = _der_tlv(0x30, _der_uint(n) + _der_uint(e))                 # RSAPublicKey SEQUENCE
    spki = _der_tlv(0x30, rsa_oid + _der_tlv(0x03, b"\x00" + pub_seq))    # SubjectPublicKeyInfo
    # 須與 cryptography 的 PEM 輸出逐位元組一致（HMAC 金鑰即 PEM bytes）：base64 每 64 字元換行
    b64 = base64.b64encode(spki).decode()
    body = "".join(b64[i : i + 64] + "\n" for i in range(0, len(b64), 64))
    return ("-----BEGIN PUBLIC KEY-----\n" + body + "-----END PUBLIC KEY-----\n").encode()


def _token_alg(tok: str) -> str:
    try:
        return (json.loads(_b64u_dec(tok.split(".")[0])).get("alg") or "").upper()
    except Exception:
        return ""


def _graphql_shaped(body: str | None) -> bool:
    """回應是否為 GraphQL 格式（JSON 物件且有 errors 或 data 鍵）。"""
    try:
        d = json.loads(body or "")
    except ValueError:
        return False
    return isinstance(d, dict) and ("errors" in d or "data" in d)


def _g5_config(policy_root: pathlib.Path) -> dict[str, typing.Any]:
    try:
        cfg = yaml.safe_load((policy_root / "vibesec.yaml").read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    if not isinstance(cfg, dict):
        return {}
    gates = cfg.get("gates")
    if not isinstance(gates, dict):
        return {}
    g5_cfg = gates.get("g5_dast_api")
    return g5_cfg if isinstance(g5_cfg, dict) else {}


def _with_query(path: str, params: typing.Mapping[str, str]) -> str:
    return f"{path}{'&' if '?' in path else '?'}{urllib.parse.urlencode(params)}"


def _gate_run(mode: str, started: datetime.datetime, controls: typing.Iterable[str]) -> gate_result.GateRun:
    return gate_result.GateRun("G5", controls=list(controls), mode=mode, scope="full", started_at=iso(started))


def _problems(incomplete_reason: str | None, has_a: bool, has_b: bool) -> list[str]:
    problems = [incomplete_reason] if incomplete_reason else []
    if not (has_a and has_b):
        problems.append(f"雙帳號測試需兩個 token（has_a={has_a}, has_b={has_b}）；缺 token 的 BOLA/JWT 檢查記為 untested")
    return problems


class _ProbeSession:
    def __init__(
        self,
        request: G5Request,
        policy: Policy,
        base_url: str,
        profile: TargetProfile | NoProfile,
        *,
        sleep: typing.Callable[[float], None] = time.sleep,
        clock: typing.Callable[[], float] = time.monotonic,
    ) -> None:
        self.request = request
        self.policy = policy
        self.base_url = base_url
        self.tokens = request.tokens
        self.profile = profile
        self.sleep = sleep
        self.clock = clock
        self.rules: dict[str, dict[str, typing.Any]] = {}
        self.results: list[dict[str, typing.Any]] = []
        self.coverage: dict[str, str] = {}
        self.coverage_reasons: dict[str, str] = {}
        self.jwks_skipped: list[str] = []
        self.zap_tools: list[dict[str, typing.Any]] = []
        self.spa_baseline_hash: str | None = None

    def probe_spa_baseline(self, auth: AuthorizedTarget) -> None:
        """#353：連線檢查後送一次隨機不存在路徑基準請求；回 200 且 Content-Type 屬 HTML 時記下正規化 body SHA-256。"""
        path = f"/__vibesec_nonexistent_{secrets.token_hex(8)}__"
        outcome = auth.request(path, method="GET", timeout=15.0)
        if (
            isinstance(outcome, HttpResponse)
            and outcome.status == 200
            and _is_html_content_type(outcome.header("Content-Type"))
        ):
            self.spa_baseline_hash = _normalized_body_hash(outcome.text, path)

    def is_spa_catchall(self, outcome: object, path: str) -> bool:
        """回應是否與 SPA catch-all 基準相同（HTTP 200 ＋ HTML Content-Type ＋ 移除請求路徑後 SHA-256 相符）。"""
        if self.spa_baseline_hash is None or not isinstance(outcome, HttpResponse):
            return False
        if outcome.status != 200 or not _is_html_content_type(outcome.header("Content-Type")):
            return False
        return _normalized_body_hash(outcome.text, path) == self.spa_baseline_hash

    def declared(self, cid: str, decl: object) -> bool:
        """decl 是 check 的宣告（profile.for_check(cid) 的回傳值）。沒有宣告 → untested（原因「未宣告」）；
        宣告不適用 → not_applicable（原因是宣告裡的理由）。這兩種情況回傳 False，探針不送任何請求、不退回猜測路徑。"""
        if isinstance(decl, NotApplicable):
            self.coverage[cid] = "not_applicable"
            self.coverage_reasons[cid] = f"受測服務宣告為不適用：{decl.reason}"
            return False
        if decl is None:
            self.coverage[cid] = "untested"
            self.coverage_reasons[cid] = self.profile.undeclared_reason(cid)
            return False
        return True

    def add(self, rule_id: str, level: str, msg: str) -> None:
        tier = "advisory" if level == "note" else self.policy.tier(rule_id)  # note = 未能實測的提示，不是發現
        self.rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
                "defaultConfiguration": {"level": level},
                "properties": {"policy_tier": tier},
            },
        )
        self.results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": SARIF_LOCATION_URI}}}],
                "properties": {"policy_tier": tier, "target_url": self.base_url},
            }
        )

    @staticmethod
    def send(
        auth: AuthorizedTarget,
        path: str,
        method: str = "GET",
        *,
        token: str | None = None,
        data: object = None,
        headers: typing.Mapping[str, str] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int | None, str]:
        outcome = auth.request(
            path,
            method=method,
            json_body=data,
            headers=headers,
            bearer_token=token,
            timeout=timeout,
        )
        if isinstance(outcome, OffOrigin):
            return None, f"拒絕：非授權來源（{outcome.reason}），未送出請求"
        if isinstance(outcome, TransportError):
            return None, outcome.reason
        assert isinstance(outcome, HttpResponse)
        return outcome.status, outcome.text

    def probe_forged_jwt(
        self, auth: AuthorizedTarget, paths: tuple[str, ...], tok_a: str, forged: str | typing.Sequence[str]
    ) -> tuple[str | None, list[str], list[str]]:
        """每條宣告的 jwt_paths 分別判定（#552）：合法 token 回 200、每個偽造 token 都回 401／403 才算這條路徑拒絕。
        回傳 (接受偽造 token 的路徑或 None, 拒絕的紀錄, 無法驗證的紀錄)。合法 token 拿不到 200、偽造 token 回 500／302、
        請求失敗的路徑都是無法驗證：以前靜默跳過，只要另一條路徑回 401 就記 pass。"""
        forged_list = [forged] if isinstance(forged, str) else list(forged)
        rejected: list[str] = []
        unverified: list[str] = []
        for p in paths:
            resp_auth = auth.request(p, method="GET", bearer_token=tok_a, timeout=15.0)
            if self.is_spa_catchall(resp_auth, p):
                unverified.append(f"{p}（{SPA_CATCHALL_REASON}）")
                continue
            s_auth = resp_auth.status if isinstance(resp_auth, HttpResponse) else None
            if s_auth != 200:
                unverified.append(f"{p}（合法 token→{s_auth if s_auth is not None else '請求失敗'}）")
                continue
            codes: list[int | None] = []
            catchall_hit = False
            for tok in forged_list:
                resp_forged = auth.request(p, method="GET", bearer_token=tok, timeout=15.0)
                if self.is_spa_catchall(resp_forged, p):
                    catchall_hit = True
                    break
                s_forged = resp_forged.status if isinstance(resp_forged, HttpResponse) else None
                codes.append(s_forged)
                if s_forged == 200:
                    return p, rejected, unverified
            if catchall_hit:
                unverified.append(f"{p}（{SPA_CATCHALL_REASON}）")
                continue
            shown = "/".join("請求失敗" if c is None else str(c) for c in codes)
            if all(c in (401, 403) for c in codes):
                rejected.append(f"{p}→{shown}")
            else:
                unverified.append(f"{p}（偽造 token→{shown}）")
        return None, rejected, unverified

    @staticmethod
    def _jwt_untested_reason(unverified: list[str]) -> str:
        return f"宣告的 jwt_paths 有 {len(unverified)} 條無法驗證（合法 token 拿不到 200，或偽造 token 沒有得到明確 401／403）：" \
               + "、".join(unverified)

    def fetch_pem(self, auth: AuthorizedTarget) -> bytes | None:
        tok_a = self.tokens.token_a or ""
        try:
            kid = json.loads(_b64u_dec(tok_a.split(".")[0])).get("kid")
        except Exception:
            kid = None
        uris = ["/.well-known/jwks.json", "/jwks.json"]
        _, body_oidc = self.send(auth, "/.well-known/openid-configuration")
        if body_oidc:
            try:
                oidc_doc = json.loads(body_oidc)
                if not isinstance(oidc_doc, dict):
                    raise TypeError("oidc root")
                ju = oidc_doc.get("jwks_uri")
                if isinstance(ju, str) and ju:
                    off = auth.check_origin(ju)
                    if off is None:
                        uris.insert(0, ju)
                    else:
                        self.jwks_skipped.append(f"OIDC discovery 的 jwks_uri {ju[:200]!r} 非授權來源，未抓取（{off.reason}）")
            except (ValueError, TypeError, KeyError):
                self.jwks_skipped.append("OIDC discovery 回應無法解析為 JSON 物件，改用預設 jwks 路徑")
        for u in uris:
            status_j, body_j = self.send(auth, u)
            if status_j is None or not body_j:
                continue
            try:
                jwk_items = json.loads(body_j).get("keys", [])
            except Exception:
                continue
            rsa_items = [k for k in jwk_items if isinstance(k, dict) and k.get("kty") == "RSA" and k.get("n") and k.get("e")]
            if not rsa_items:
                continue
            chosen = next((k for k in rsa_items if kid and k.get("kid") == kid), rsa_items[0])
            n = int.from_bytes(_b64u_dec(chosen["n"]), "big")
            e = int.from_bytes(_b64u_dec(chosen["e"]), "big")
            return _spki_pem(n, e)
        return None

    def _swept(self, cid: str, label: str, results: list[tuple[str, int | None]], hits: list[str], *,
               rule_id: str, level: str, finding: str, clean: str,
               undetermined: typing.Callable[[int | None], bool] = lambda st: st is None,
               counted: typing.Callable[[int], bool] | None = None, counted_desc: str = "") -> None:
        """逐條宣告路徑的檢查（swagger、cors、debug）共用的判定：有命中 → fail，記一筆發現（訊息是 finding 加上命中的路徑）；
        有路徑請求失敗（undetermined 為真，預設是沒有回應）→ untested；每一條都有回應、沒有命中 → pass，原因寫出條數與 clean。
        counted（#492）：只有這些狀態碼的回應算「輸入到達了 handler」、可以當成沒有命中的證據（例如 404 代表路徑不存在，
        不能證明沒有反射 Origin）。沒有一條採計 → untested，原因列出路徑與狀態碼；部分採計時依採計的條數判定 pass，
        原因寫出被排除的條數與路徑。命中不受 counted 限制（404 頁面上反射 Origin 仍是命中）。"""
        failed = [p if st is None else f"{p}（HTTP {st}）" for p, st in results if undetermined(st)]
        rest = [(p, st) for p, st in results if not undetermined(st)]
        excluded = [f"{p}（HTTP {st}）" for p, st in rest if counted is not None and not counted(st)]
        kept = len(rest) - len(excluded)
        if hits:
            self.add(rule_id, level, f"{finding}：{'、'.join(hits)}")
            self.coverage[cid] = "fail"
        elif failed:
            self.coverage[cid] = "untested"
            self.coverage_reasons[cid] = f"宣告的 {label} 有 {len(failed)} 條請求失敗，無法判定：{'、'.join(failed)}"
        elif not kept:
            self.coverage[cid] = "untested"
            self.coverage_reasons[cid] = (f"宣告的 {len(results)} 條 {label} 沒有一條回{counted_desc}，輸入沒有到達 handler，"
                                          f"無法判定：{'、'.join(excluded)}")
        else:
            self.coverage[cid] = "pass"
            if excluded:
                self.coverage_reasons[cid] = (f"{kept} 條宣告的 {label} 回{counted_desc}、{clean}；另有 {len(excluded)} 條"
                                              f"不採計：{'、'.join(excluded)}")
            else:
                self.coverage_reasons[cid] = f"{len(results)} 條宣告的 {label} 皆有回應、{clean}"

    def check_swagger(self, auth: AuthorizedTarget) -> None:
        paths = self.profile.for_check("swagger_exposed")
        if not self.declared("swagger_exposed", paths):
            return
        results: list[tuple[str, int | None]] = []
        hits: list[str] = []
        catchall: list[str] = []
        for p in paths:
            outcome = auth.request(p, method="GET", timeout=15.0)
            if self.is_spa_catchall(outcome, p):
                catchall.append(p)
                continue
            st = outcome.status if isinstance(outcome, HttpResponse) else None
            results.append((p, st))
            if st == 200:
                hits.append(p)
        if not hits and catchall:
            self.coverage["swagger_exposed"] = "untested"
            self.coverage_reasons["swagger_exposed"] = f"{SPA_CATCHALL_REASON}：{'、'.join(catchall)}"
            return
        self._swept("swagger_exposed", "doc_paths", results, hits,
                    rule_id="vibesec.g5.swagger-exposed", level="warning",
                    finding="API 文件/schema 對外暴露（開發便利設定外溢）",
                    clean="沒有一條回 200（文件未對外暴露）",
                    # 5xx 是伺服器錯誤，不代表文件沒有對外暴露（#552）
                    undetermined=lambda st: st is None or st >= 500)

    def check_graphql(self, auth: AuthorizedTarget) -> None:
        path = self.profile.for_check("graphql_introspection")
        if not self.declared("graphql_introspection", path):
            return
        s, body = self.send(auth, path, "POST", data={"query": "{__schema{types{name}}}"})
        if s == 200 and "__schema" in (body or ""):
            self.add("vibesec.g5.graphql-introspection", "warning", "GraphQL introspection 開啟（洩漏 schema）")
            self.coverage["graphql_introspection"] = "fail"
        elif s in (200, 400) and _graphql_shaped(body):
            self.coverage["graphql_introspection"] = "pass"
            self.coverage_reasons["graphql_introspection"] = f"POST {path} 以 GraphQL 格式回應，不含 __schema（introspection 已關閉）"
        else:
            # 404／405 也一樣：宣告了 GraphQL 路徑卻沒有 GraphQL 端點，無法判定（不再推斷為不適用，#319）
            self.coverage["graphql_introspection"] = "untested"
            self.coverage_reasons["graphql_introspection"] = (
                f"POST {path} 回 HTTP {s}，不是 GraphQL 格式的拒絕回應，無法判定"
                if s is not None
                else f"POST {path} 請求失敗"
            )

    def check_cors(self, auth: AuthorizedTarget) -> None:
        paths = self.profile.for_check("cors_reflect_origin")
        if not self.declared("cors_reflect_origin", paths):
            return
        evil = "https://vibesec-cors-probe.invalid"
        tok = self.tokens.token_a if self.tokens.has_a else None
        results: list[tuple[str, int | None]] = []
        reflected: list[str] = []
        for p in paths:
            outcome = auth.request(p, headers={"Origin": evil}, bearer_token=tok, timeout=15.0)
            if not isinstance(outcome, HttpResponse):   # TransportError；OffOrigin 由 schema 排除，一樣當成請求失敗
                results.append((p, None))
                continue
            results.append((p, outcome.status))
            acao = outcome.header("Access-Control-Allow-Origin")
            acac = outcome.header("Access-Control-Allow-Credentials")
            if acao == evil and str(acac).lower() == "true":
                reflected.append(f"{p}（HTTP {outcome.status}）")
        self._swept("cors_reflect_origin", "api_paths", results, reflected,
                    rule_id="vibesec.g5.cors-reflect-origin", level="error",
                    finding="CORS 反射任意 Origin 且 Access-Control-Allow-Credentials: true",
                    clean="沒有反射 Origin（或未同時帶 Allow-Credentials: true）",
                    # 只有 2xx 代表請求到達了 handler、CORS 標頭是它的真實回應（#492）
                    counted=CORS_COUNTED, counted_desc=" 2xx")

    def check_stacktrace(self, auth: AuthorizedTarget) -> None:
        paths = self.profile.for_check("debug_stacktrace")
        if not self.declared("debug_stacktrace", paths):
            return
        markers = ("Traceback (most recent call last)", 'File "', "Exception", "at line")
        results: list[tuple[str, int | None]] = []
        leaked: list[str] = []
        for path in paths:
            s, body = self.send(auth, path, "POST", data=dict(STACKTRACE_PROBE_BODY))
            results.append((path, s))
            if s is not None and body and any(m in body for m in markers):
                leaked.append(path)
        self._swept("debug_stacktrace", "api_paths", results, leaked,
                    rule_id="vibesec.g5.debug-stacktrace", level="warning",
                    finding="錯誤回應洩漏 stack trace（Debug Mode 外溢）",
                    clean="型別混淆的輸入沒有讓錯誤回應洩漏 stack trace",
                    # 2xx、輸入驗證錯誤（400、422）與 500 代表型別混淆的輸入到達 handler；404、405、401／403、501–599
                    # 等沒有 stack trace 的回應不採計（#492）。有 stack trace 不論狀態碼都是命中
                    counted=STACKTRACE_COUNTED, counted_desc=" 2xx、400、422 或 500")

    def jwt_preflight(self, cid: str) -> tuple[str, ...] | None:
        """jwt_* 的前置判斷，順序：宣告不適用 → 缺 token（untested）→ token 不是 JWT（not_applicable）→ 未宣告（untested）。
        回傳 None 時 coverage 已記好；否則回傳宣告的 jwt_paths。"""
        paths = self.profile.for_check(cid)
        if isinstance(paths, NotApplicable):
            self.declared(cid, paths)
            return None
        if not self.tokens.has_a:
            self.coverage[cid] = "untested"
            self.coverage_reasons[cid] = "缺帳號 A 的 token，無法送偽造的 JWT"
            return None
        if (self.tokens.token_a or "").count(".") != 2:
            self.coverage[cid] = "not_applicable"
            self.coverage_reasons[cid] = "提供的 token 不是 JWT（帳號 A 的 token 不是三段格式）"
            return None
        return paths if self.declared(cid, paths) else None

    def check_jwt_none(self, auth: AuthorizedTarget) -> None:
        paths = self.jwt_preflight("jwt_alg_none")
        if paths is None:
            return
        tok_a = self.tokens.token_a or ""
        try:
            _, payload_b64, _ = tok_a.split(".")
            payload = json.loads(_b64u_dec(payload_b64))
            # 大小寫變體都試（#552）：有些函式庫只擋小寫的 none
            forged = [f"{b64url(json.dumps({'alg': alg, 'typ': 'JWT'}).encode())}.{b64url(json.dumps(payload).encode())}."
                      for alg in ("none", "None", "NONE")]
            accepted, rejected, unverified = self.probe_forged_jwt(auth, paths, tok_a, forged)
            if accepted:
                self.add("vibesec.g5.jwt-alg-none", "error", f"受保護端點 {accepted} 接受 alg:none 偽造 JWT（授權繞過）")
                self.coverage["jwt_alg_none"] = "fail"
            elif unverified:
                self.coverage["jwt_alg_none"] = "untested"
                self.coverage_reasons["jwt_alg_none"] = self._jwt_untested_reason(unverified)
            else:
                self.coverage["jwt_alg_none"] = "pass"
                self.coverage_reasons["jwt_alg_none"] = (f"{len(rejected)} 條宣告的 jwt_paths 都拒絕 alg:none／None／NONE 的偽造 token"
                                                         f"（{'、'.join(rejected)}）")
        except Exception:
            self.coverage["jwt_alg_none"] = "untested"

    def check_jwt_confusion(self, auth: AuthorizedTarget) -> None:
        paths = self.jwt_preflight("jwt_alg_confusion")
        if paths is None:
            return
        tok_a = self.tokens.token_a or ""
        alg = _token_alg(tok_a)
        if alg.startswith("HS"):
            self.coverage["jwt_alg_confusion"] = "not_applicable"
            self.coverage_reasons["jwt_alg_confusion"] = "token 使用對稱演算法（HS*），無公鑰可混淆"
            return
        pem = self.fetch_pem(auth)
        if not pem:
            self.coverage["jwt_alg_confusion"] = "untested"
            skip = "；".join(self.jwks_skipped)
            if skip:
                self.coverage_reasons["jwt_alg_confusion"] = f"未能從同源 JWKS 取得 RSA 公鑰；{skip}"
            self.add(
                "vibesec.g5.jwt-alg-confusion",
                "note",
                "未能從 JWKS 取得 RSA 公鑰 → untested，建議人工/Burp 驗證" + (f"（{skip}）" if skip else ""),
            )
            return
        try:
            _, p_b64, _ = tok_a.split(".")
            new_h = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
            sig = b64url(hmac.new(pem, f"{new_h}.{p_b64}".encode(), hashlib.sha256).digest())
            forged = f"{new_h}.{p_b64}.{sig}"
            accepted, rejected, unverified = self.probe_forged_jwt(auth, paths, tok_a, forged)
            if accepted:
                self.add(
                    "vibesec.g5.jwt-alg-confusion",
                    "error",
                    f"受保護端點 {accepted} 接受以公鑰 PEM 當 HMAC 金鑰的 HS256 偽造 JWT（RS256→HS256 混淆）",
                )
                self.coverage["jwt_alg_confusion"] = "fail"
            elif unverified:
                self.coverage["jwt_alg_confusion"] = "untested"
                self.coverage_reasons["jwt_alg_confusion"] = self._jwt_untested_reason(unverified)
            else:
                self.coverage["jwt_alg_confusion"] = "pass"
                self.coverage_reasons["jwt_alg_confusion"] = (f"{len(rejected)} 條宣告的 jwt_paths 都拒絕 HS256 混淆的偽造 token"
                                                              f"（{'、'.join(rejected)}）")
        except Exception:
            self.coverage["jwt_alg_confusion"] = "untested"

    def check_bola(self, auth: AuthorizedTarget) -> None:
        resources = self.profile.for_check("bola_idor")
        if not self.declared("bola_idor", resources):
            return
        assert isinstance(resources, tuple)
        tok_a = self.tokens.token_a or ""
        tok_b = self.tokens.token_b or ""
        if not (self.tokens.has_a and self.tokens.has_b):
            self.coverage["bola_idor"] = "untested"
            self.coverage_reasons["bola_idor"] = "缺帳號 A 或帳號 B 的 token，無法做雙帳號比對"
            return
        leaked: list[str] = []
        unverified: list[str] = []
        for res in resources:
            outcome = self._bola_resource(auth, res, tok_a, tok_b)
            if outcome is None:
                continue
            (leaked if outcome[0] else unverified).append(outcome[1])
        if leaked:
            self.add(
                "vibesec.g5.bola-cross-account",
                "error",
                f"雙帳號 BOLA 實證：帳號 B 可存取帳號 A 的資源 {'、'.join(leaked)}（HTTP 200）",
            )
            self.coverage["bola_idor"] = "fail"
        elif unverified:
            self.coverage["bola_idor"] = "untested"
            self.coverage_reasons["bola_idor"] = (f"宣告的 {len(resources)} 筆資源中有 {len(unverified)} 筆無法判定："
                                                  + "；".join(unverified))
        else:
            self.coverage["bola_idor"] = "pass"
            self.coverage_reasons["bola_idor"] = (f"驗過 {len(resources)} 筆宣告的資源：帳號 A 取得 200"
                                                  "（有 owner_marker 的也含 marker），帳號 B 皆被拒（401/403/404）")

    def _bola_resource(self, auth: AuthorizedTarget, res: BolaResource, tok_a: str, tok_b: str) -> tuple[bool, str] | None:
        """單筆宣告資源的判定：(True, 說明) 是 B 讀到 A 的資料；(False, 說明) 是無法判定；None 是驗過。
        B 拿到 200 且內容含 marker（沒宣告 marker 時只看 200）就是 fail，不論 A 的回應如何。"""
        s_a, body_a = self.send(auth, res.path, token=tok_a)
        s_b, body_b = self.send(auth, res.path, token=tok_b)
        marker = res.owner_marker
        if s_b == 200 and (marker is None or marker in (body_b or "")):
            return True, res.path
        if s_a != 200:
            return False, f"{res.path}（帳號 A→{s_a if s_a is not None else '請求失敗'}，確認不了資源存在）"
        if marker is not None and marker not in (body_a or ""):
            return False, f"{res.path}（帳號 A 的回應不含 owner_marker，確認不了資源屬於 A）"
        if s_b in (401, 403, 404):
            return None
        if s_b == 200:
            return False, f"{res.path}（帳號 B→200 但內容不含 owner_marker）"
        return False, f"{res.path}（帳號 B→{s_b if s_b is not None else '請求失敗'}）"

    def check_ssrf(self, auth: AuthorizedTarget) -> None:
        candidates = self.profile.for_check("ssrf_metadata")
        if not self.declared("ssrf_metadata", candidates):
            return
        meta = "http://169.254.169.254/latest/meta-data/"
        tok_a = self.tokens.token_a
        meta_markers = ("ami-id", "instance-id", "iam/security-credentials", '"compute"')

        def ssrf_try(c: SsrfCandidate, params: typing.Mapping[str, str]) -> tuple[int | None, str]:
            if c.method == "GET":
                return self.send(auth, _with_query(c.path, params), "GET", token=tok_a)
            return self.send(auth, c.path, c.method, token=tok_a, data=dict(params))

        hits: dict[str, str] = {}   # rule_id → 第一個命中的端點說明（每條規則最多一筆發現）
        unverified: list[str] = []
        for c in candidates:
            where = f"{c.method} {c.path}（{c.param}）"
            s_meta, body_meta = ssrf_try(c, {c.param: meta})
            body_meta = (body_meta or "").replace(meta, "")
            if s_meta == 200 and any(ind in body_meta for ind in meta_markers):
                hits.setdefault("vibesec.g5.ssrf-metadata", f"SSRF：端點 {where} 可讀取雲端 metadata 169.254.169.254")
            # 內部位址 canary：宣告的（ssrf_metadata.canary）優先，否則打目標自己的 openapi（#552）
            canary = c.canary_url or f"http://127.0.0.1:{auth.origin.port}/openapi.json"
            marker = c.canary_marker or "openapi"
            s_can, body_can = ssrf_try(c, {c.param: canary})
            if s_can == 200 and marker in (body_can or "").replace(canary, ""):
                hits.setdefault("vibesec.g5.ssrf-internal-fetch",
                                f"SSRF：端點 {where} 會替使用者抓取內部位址 127.0.0.1（loopback canary 命中）")
            if hits:
                continue
            # 明確拒絕：metadata URL 與內部位址 canary 都得到 400／403，而且與無關參數的回應不同（避免把「本來就 400」
            # 當成拒絕）。只看 metadata 的話，只用 denylist 擋 169.254、其他內網位址照抓的端點會記 pass（#552）
            s_base, _ = ssrf_try(c, {"vibesec_unrelated": "x"})
            refused = lambda st: st in (400, 403) and s_base != st
            if refused(s_meta) and refused(s_can):
                continue
            if refused(s_meta):
                unverified.append(f"{where}→metadata 被拒，但內部位址 canary {canary}→"
                                  f"{s_can if s_can is not None else '請求失敗'}，既沒有被明確拒絕、也沒確認抓到（canary 可能打不到："
                                  "目標在反向代理後、或該位址沒有標記；可在受測服務宣告 ssrf_metadata.canary 指定）")
                continue
            unverified.append(f"{where}→{s_meta if s_meta is not None else '請求失敗'}"
                              + ("（接受了內部 URL 但未見 metadata 內容）" if s_meta == 200 else ""))
        for rule_id, msg in hits.items():
            self.add(rule_id, "error", msg)
        if hits:
            self.coverage["ssrf_metadata"] = "fail"
        elif unverified:
            self.coverage["ssrf_metadata"] = "untested"
            self.coverage_reasons["ssrf_metadata"] = (f"宣告的 {len(candidates)} 個候選端點中有 {len(unverified)} 個沒有明確拒絕"
                                                      "內部位址（metadata 與 canary 都 400／403 且與無關參數的回應不同），無法判定："
                                                      + "；".join(unverified))
        else:
            self.coverage["ssrf_metadata"] = "pass"
            self.coverage_reasons["ssrf_metadata"] = (f"驗過 {len(candidates)} 個宣告的候選端點：metadata URL 與內部位址 canary "
                                                      "皆被明確拒絕")

    def check_session(self, auth: AuthorizedTarget) -> None:
        protected = self.profile.for_check("session_check")
        if not self.declared("session_check", protected):
            return
        assert isinstance(protected, tuple)
        leaked: list[str] = []
        unknown: list[str] = []
        for pth in protected:
            resp_anon = auth.request(pth, method="GET", timeout=15.0)
            resp_bad = auth.request(pth, method="GET", bearer_token="vibesec.invalid.token", timeout=15.0)
            if self.is_spa_catchall(resp_anon, pth) or self.is_spa_catchall(resp_bad, pth):
                unknown.append(f"{pth}（{SPA_CATCHALL_REASON}）")
                continue
            s_anon = resp_anon.status if isinstance(resp_anon, HttpResponse) else None
            s_bad = resp_bad.status if isinstance(resp_bad, HttpResponse) else None
            open_codes = [c for c in (s_anon, s_bad) if c is not None and 200 <= c < 300]
            if open_codes:
                leaked.append(f"{pth}（無 token→{s_anon}、無效 token→{s_bad}）")
            elif s_anon in (401, 403) and s_bad in (401, 403):
                continue
            else:
                unknown.append(f"{pth}（{s_anon}/{s_bad}）")
        if leaked:
            self.add(
                "vibesec.g5.missing-session-check",
                "error",
                "受保護端點未驗證 token 即回 2xx（前端防禦假象）：" + "；".join(leaked),
            )
            self.coverage["session_check"] = "fail"
        elif unknown:
            self.coverage["session_check"] = "untested"
            self.coverage_reasons["session_check"] = "回應非 401/403，無法判定：" + "；".join(unknown)
        else:
            self.coverage["session_check"] = "pass"
            self.coverage_reasons["session_check"] = (f"{len(protected)} 條宣告的 protected_paths 在無 token 與無效 token 時"
                                                      "皆回 401/403")

    def check_rate_limit(self, auth: AuthorizedTarget) -> None:
        login = self.profile.for_check("rate_limit")
        if not self.declared("rate_limit", login):
            return
        assert isinstance(login, LoginEndpoint)
        where = f"{login.method} {login.path}"
        codes: list[int | None] = []
        catchall_hits = 0
        for _ in range(RATE_LIMIT_ATTEMPTS):
            creds = {login.username_field: RATE_LIMIT_PROBE_USER, login.password_field: secrets.token_urlsafe(18)}
            if login.format == "form":
                outcome = auth.request(login.path, method=login.method, body=urllib.parse.urlencode(creds).encode(),
                                       headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=15.0)
            else:
                outcome = auth.request(login.path, method=login.method, json_body=creds, timeout=15.0)
            if self.is_spa_catchall(outcome, login.path):
                catchall_hits += 1
            codes.append(outcome.status if isinstance(outcome, HttpResponse) else None)
        # 出現 429 才是速率限制的證據；請求失敗、5xx、404／405 混在其中時，沒看到 429 不代表沒有限制（#552：以前只有
        # 全部失敗或全部 404／405 才記 untested，全部 500 或失敗與 404 混雜會誤報缺速率限制）
        odd = [c for c in codes if c is None or c >= 500 or c in (404, 405)]
        shown = "、".join("請求失敗" if c is None else str(c) for c in codes)
        if 429 in codes:
            self.coverage["rate_limit"] = "pass"
            self.coverage_reasons["rate_limit"] = f"{where} 連續 {RATE_LIMIT_ATTEMPTS} 次失敗的登入內出現 429"
        elif catchall_hits:
            self.coverage["rate_limit"] = "untested"
            self.coverage_reasons["rate_limit"] = f"{where}：{SPA_CATCHALL_REASON}（{catchall_hits}/{RATE_LIMIT_ATTEMPTS} 次回應命中基準）"
        elif all(c is None for c in codes):
            self.coverage["rate_limit"] = "untested"
            self.coverage_reasons["rate_limit"] = f"{where} 的請求全部失敗"
        elif all(c in (404, 405) for c in codes):
            self.coverage["rate_limit"] = "untested"
            self.coverage_reasons["rate_limit"] = f"宣告的登入端點 {where} 回 HTTP {codes[0]}，沒有可測的登入端點"
        elif odd:
            self.coverage["rate_limit"] = "untested"
            self.coverage_reasons["rate_limit"] = (f"{where} 的 {RATE_LIMIT_ATTEMPTS} 次請求有 {len(odd)} 次請求失敗、5xx 或 404／405"
                                                   f"（{shown}），沒有 429 也無法判定缺速率限制")
        else:
            self.add("vibesec.g5.missing-rate-limit", "warning",
                     f"登入端點 {where} {RATE_LIMIT_ATTEMPTS} 次連續請求未見 429（缺 Rate Limiting / Captcha）")
            self.coverage["rate_limit"] = "fail"

    @staticmethod
    def _parse_retry_after(value: str | None) -> float | None:
        """解析 HTTP Retry-After 標頭（非負秒數或 HTTP-date）；無法解析或為負數 → None。"""
        if not value:
            return None
        raw = value.strip()
        try:
            secs = float(raw)
            return secs if secs >= 0 else None
        except ValueError:
            pass
        try:
            dt = email.utils.parsedate_to_datetime(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            delta = (dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            return max(0.0, delta)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _format_status_counts(codes: typing.Sequence[int | None]) -> str:
        counts = collections.Counter("請求失敗" if c is None else str(c) for c in codes)
        return "、".join(f"{k}×{v}" for k, v in counts.items())

    def check_rate_limit_llm(self, auth: AuthorizedTarget) -> None:
        """LLM 端點速率限制探針（#447）：依 llm.rate_limit 在 window_seconds 內依序送 max_requests + 1 次短請求。
        看到 429 → pass 並冷卻；全部 2xx 且未超過時間窗 → fail（vibesec.g5.missing-rate-limit）；其餘 → untested。
        不看回應 body 的自報配額欄位；只有 Retry-After 沒有 429 不算 pass。"""
        na = self.profile.for_check("rate_limit_llm")
        if isinstance(na, NotApplicable):
            self.coverage["rate_limit_llm"] = "not_applicable"
            self.coverage_reasons["rate_limit_llm"] = f"受測服務宣告為不適用：{na.reason}"
            return
        llm = self.profile.llm()
        if llm is None:
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = self.profile.undeclared_reason("llm")
            return
        if llm.rate_limit is None:
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = self.profile.undeclared_reason("llm.rate_limit")
            return
        max_req = llm.rate_limit.max_requests
        window = llm.rate_limit.window_seconds
        attempts = max_req + 1
        if attempts > LLM_RATE_LIMIT_MAX_ATTEMPTS:
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = (
                f"宣告的配額（{max_req}＋1＝{attempts} 次）超過探針上限（{LLM_RATE_LIMIT_MAX_ATTEMPTS} 次），未送出請求"
            )
            return

        chat = llm.chat
        session_val = f"vibesec-rate-limit-{secrets.token_hex(8)}" if chat.session_field else None
        payload = chat.body(LLM_RATE_LIMIT_PROMPT, session=session_val)
        where = f"{chat.method} {chat.path}"

        codes: list[int | None] = []
        retry_after_raw: str | None = None
        t0 = self.clock()
        for _ in range(attempts):
            outcome = auth.request(chat.path, method=chat.method, json_body=payload, timeout=15.0)
            if isinstance(outcome, HttpResponse):
                codes.append(outcome.status)
                if outcome.status == 429:
                    retry_after_raw = outcome.header("retry-after")
                    break
            else:
                codes.append(None)
        elapsed = self.clock() - t0
        summary = self._format_status_counts(codes)

        if 429 in codes:
            parsed_ra = self._parse_retry_after(retry_after_raw)
            cooldown = min(
                float(parsed_ra if parsed_ra is not None else window),
                float(LLM_RATE_LIMIT_MAX_COOLDOWN_SECONDS),
            )
            self.sleep(cooldown)
            self.coverage["rate_limit_llm"] = "pass"
            self.coverage_reasons["rate_limit_llm"] = (
                f"LLM 端點 {where} 於第 {len(codes)}/{attempts} 次請求出現 429"
                f"（宣告配額 {max_req}/{window}s；冷卻 {cooldown:g}s；狀態：{summary}）"
            )
            return
        if all(c is None for c in codes):
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = f"LLM 端點 {where} 的請求全部失敗（{summary}）"
            return
        if any(c in (401, 403) for c in codes):
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = (
                f"LLM 端點 {where} 需要認證（狀態：{summary}），無法判定速率限制"
            )
            return
        if not all(c is not None and 200 <= c < 300 for c in codes):
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = (
                f"LLM 端點 {where} 出現非 2xx 回應或請求失敗（狀態：{summary}），無法判定缺速率限制"
            )
            return
        if elapsed > window:
            self.coverage["rate_limit_llm"] = "untested"
            self.coverage_reasons["rate_limit_llm"] = (
                f"LLM 端點 {where} 實際耗時 {elapsed:.2f}s 超過宣告時間窗 {window}s 且未見 429（狀態：{summary}），無法判定"
            )
            return
        self.add(
            "vibesec.g5.missing-rate-limit",
            "warning",
            f"LLM 端點 {where} 於 {window}s 內連續 {attempts} 次請求皆回 2xx、未見 429"
            f"（宣告配額 {max_req}/{window}s；缺速率限制）",
        )
        self.coverage["rate_limit_llm"] = "fail"

    def merge_zap(self) -> None:
        zap = self.request.zap
        if zap is None:
            unavailable_reason = "沒有 ZAP 彙整結果（reports/g5-zap.json：FileNotFoundError）"
            for scan_name in ZAP_SCANS:
                self.coverage[scan_name] = "untested"
                self.coverage_reasons[scan_name] = unavailable_reason
            return
        if isinstance(zap, ZapUnavailable):
            for scan_name in ZAP_SCANS:
                self.coverage[scan_name] = "untested"
                self.coverage_reasons[scan_name] = zap.reason
            return
        try:
            staged_cov: dict[str, str] = {}
            staged_reasons: dict[str, str] = {}
            for cov_name, cov_item in zap["coverage"].items():
                if not isinstance(cov_item, dict) or cov_item.get("state") not in _VALID_COV_STATES:
                    raise ValueError("zap coverage")
                staged_cov[str(cov_name)] = str(cov_item["state"])
                if cov_item.get("reason"):
                    staged_reasons[str(cov_name)] = str(cov_item["reason"])
            staged_rules: dict[str, dict[str, typing.Any]] = {}
            for rid, rule_obj in zap["rules"].items():
                if not isinstance(rid, str) or not rid or not isinstance(rule_obj, dict):
                    raise ValueError("zap rules")
                staged_rules[rid] = rule_obj
            staged_results: list[dict[str, typing.Any]] = []
            for item in zap["results"]:
                if not isinstance(item, dict) or not isinstance(item.get("ruleId"), str) or not item["ruleId"]:
                    raise ValueError("zap result")
                props = item.get("properties")
                if not isinstance(props, dict) or props.get("policy_tier") not in _VALID_TIERS:
                    raise ValueError("zap policy_tier")
                staged_results.append(item)
            staged_tools: list[dict[str, typing.Any]] = []
            for tool_item in zap.get("tools") or ():
                if not isinstance(tool_item, dict) or not isinstance(tool_item.get("name"), str) or not isinstance(tool_item.get("state"), str):
                    raise ValueError("zap tools")
                staged_tools.append(tool_item)
        except Exception as e:
            for scan_name in ZAP_SCANS:
                self.coverage[scan_name] = "untested"
                self.coverage_reasons[scan_name] = f"沒有 ZAP 彙整結果（reports/g5-zap.json：{type(e).__name__}）"
            return

        self.coverage.update(staged_cov)
        self.coverage_reasons.update(staged_reasons)
        for rid, rule_obj in staged_rules.items():
            self.rules.setdefault(rid, rule_obj)
        self.results.extend(staged_results)
        self.zap_tools = staged_tools

    def build_outcome(
        self, mode: str, started: datetime.datetime, incomplete_reason: str | None
    ) -> tuple[G5Outcome, dict[str, str]]:
        sarif = gate_result.sarif({"name": TOOL_NAME, "version": TOOL_VERSION}, list(self.rules.values()), self.results)
        blocking = sum(1 for r in self.results if r["properties"]["policy_tier"] == "blocking")
        advisory = sum(1 for r in self.results if r["properties"]["policy_tier"] == "advisory")

        def cov_reason(cid: str, st: str) -> str | None:
            if cid in self.coverage_reasons:
                return self.coverage_reasons[cid]
            if st == "untested":
                return "缺 token 或目標限制，未能實測"
            if st == "not_applicable":
                return "此目標不適用該檢查"
            return None

        run = _gate_run(mode, started, EXEC_ORDER)
        run.tool(TOOL_NAME, "ran", version=TOOL_VERSION, exit_code=0, output_ref=self.request.sarif_ref)
        for t in self.zap_tools:
            run.tool(
                t["name"],
                t["state"],
                version=t.get("version"),
                exit_code=t.get("exit_code"),
                output_ref=t.get("output_ref"),
                duration_seconds=t.get("duration_seconds"),
            )
        for cid, st in self.coverage.items():
            run.cover(cid, st, cov_reason(cid, st))
        run.count(blocking=blocking, advisory=advisory)
        for prob in _problems(incomplete_reason, self.tokens.has_a, self.tokens.has_b):
            run.problem(prob)
        for note in self.tokens.auth_notes:
            run.note(note)
        gate = run.result()

        findings = tuple(
            G5Finding(
                rule_id=str(r["ruleId"]),
                policy_tier=str(r["properties"]["policy_tier"]),
                level=str(r.get("level") or "warning"),
                message=str((r.get("message") or {}).get("text") or ""),
                source=str(r["properties"].get("source") or TOOL_NAME),
            )
            for r in self.results
            if r.get("level") != "note"
        )
        full_cov = types.MappingProxyType({c["control_id"]: c["state"] for c in gate["coverage"]})
        return G5Outcome(gate=gate, sarif=sarif, findings=findings, coverage=full_cov), dict(self.coverage)


def _not_probed(mode: str, started: datetime.datetime, reason: str) -> G5Outcome:
    """設定讀不到（政策、受測服務宣告）：所有檢查記 untested、閘門 incomplete，未送出任何探針。"""
    run = _gate_run(mode, started, (*CHECKS, *ZAP_SCANS))
    run.tool(TOOL_NAME, "error", version=TOOL_VERSION)
    for cid in (*CHECKS, *ZAP_SCANS):
        run.cover(cid, "untested", reason)
    run.problem(f"{reason}；未送出任何探針")
    gate = run.result()
    return G5Outcome(
        gate=gate,
        sarif=None,
        findings=(),
        coverage=types.MappingProxyType({c["control_id"]: c["state"] for c in gate["coverage"]}),
    )


def _execute_probes(
    request: G5Request,
    *,
    transport: TargetTransport | None = None,
    sleep: typing.Callable[[float], None] = time.sleep,
    clock: typing.Callable[[], float] = time.monotonic,
) -> tuple[G5Outcome, dict[str, str]]:
    started = request.started_at or datetime.datetime.now(datetime.timezone.utc)
    policy, problem = load_policy(request.policy_root)
    mode = effective_mode(policy)

    if not request.target_url:
        run = _gate_run(mode, started, (*CHECKS, *ZAP_SCANS))
        run.tool(TOOL_NAME, "missing", version=TOOL_VERSION, exit_code=0, output_ref=request.sarif_ref)
        run.problem("VIBESEC_TARGET_URL 未設定；未送出任何探針")
        gate = run.result()
        out = G5Outcome(
            gate=gate,
            sarif=None,
            findings=(),
            coverage=types.MappingProxyType({c["control_id"]: c["state"] for c in gate["coverage"]}),
        )
        return out, {}

    base_url = request.target_url.rstrip("/")
    if problem or policy is None:
        return _not_probed(mode, started, problem or "blocking-policy 無法讀取"), {}

    profile = request.profile if request.profile is not None else load_target_profile(request.policy_root, base_url)
    if isinstance(profile, InvalidProfile):
        # 宣告檔讀不到、無法解析或不符 schema：無從得知哪些檢查該怎麼測 → 一個請求都不送（#319）
        return _not_probed(mode, started, f"受測服務宣告無效（{profile.reason}）"), {}

    # 動態登入失敗或靜態 JWT 已過期（#545）：直接記 incomplete，不送任何探針
    if request.tokens.auth_error:
        return _not_probed(mode, started, request.tokens.auth_error), {}
    now_ts = started.timestamp()
    extra_notes = list(request.tokens.auth_notes)
    for label, tok in (("A", request.tokens.token_a), ("B", request.tokens.token_b)):
        if not tok:
            continue
        st, msg = g5_auth.check_jwt_expiry(tok, now=now_ts)
        if st == "expired":
            return _not_probed(mode, started, f"帳號 {label} {msg}"), {}
        if st == "opaque" and msg and msg not in extra_notes:
            extra_notes.append(msg)
    if tuple(extra_notes) != request.tokens.auth_notes:
        request = dataclasses.replace(
            request,
            tokens=ProbeTokens(
                token_a=request.tokens.token_a,
                token_b=request.tokens.token_b,
                auth_error=request.tokens.auth_error,
                auth_notes=tuple(extra_notes),
            ),
        )

    session = _ProbeSession(request, policy, base_url, profile, sleep=sleep, clock=clock)
    auth_or_denied = authorize_target(
        base_url,
        root=request.policy_root,
        transport=transport,
        user_agent=USER_AGENT,
    )
    incomplete_reason: str | None = None
    auth: AuthorizedTarget | None = None
    if isinstance(auth_or_denied, TargetDenied):
        reachable = False
        incomplete_reason = f"目標未通過授權檢查（config/targets.yaml）：{auth_or_denied.reason}；未送出任何探針"
    else:
        auth = auth_or_denied
        status, _ = session.send(auth, "/")   # 連線檢查：任何 HTTP 回應都算連得上（不預設目標有哪個路徑，#319）
        reachable = status is not None
        if not reachable:
            incomplete_reason = f"目標 {base_url} 無法連線"

    if reachable and auth is not None:
        if any(
            (d := profile.for_check(cid)) is not None and not isinstance(d, NotApplicable)
            for cid in ("swagger_exposed", "jwt_alg_none", "jwt_alg_confusion", "session_check", "rate_limit")
        ):
            session.probe_spa_baseline(auth)
        session.check_swagger(auth)
        session.check_graphql(auth)
        session.check_cors(auth)
        session.check_stacktrace(auth)
        session.check_jwt_none(auth)
        session.check_jwt_confusion(auth)
        session.check_bola(auth)
        session.check_ssrf(auth)
        session.check_session(auth)
        session.check_rate_limit(auth)
        session.check_rate_limit_llm(auth)
    else:
        for skipped_cid in ("jwt_alg_none", "jwt_alg_confusion", "bola_idor", "session_check"):
            session.coverage[skipped_cid] = "untested"
    session.merge_zap()
    return session.build_outcome(mode, started, incomplete_reason)


def run_probes(
    request: G5Request,
    *,
    transport: TargetTransport | None = None,
    sleep: typing.Callable[[float], None] = time.sleep,
    clock: typing.Callable[[], float] = time.monotonic,
) -> G5Outcome:
    """執行 G5 黑箱探針並回傳純值 G5Outcome（無檔案與環境變數副作用）。"""
    return _execute_probes(request, transport=transport, sleep=sleep, clock=clock)[0]


def _read_token_file(token_dir: str, name: str) -> str | None:
    if not token_dir:
        return None
    f = pathlib.Path(token_dir) / name
    if not f.is_file():
        return None
    val = f.read_text(encoding="utf-8").strip()
    return val or None


def _load_zap_file(path: pathlib.Path) -> typing.Mapping[str, typing.Any] | ZapUnavailable:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("zap root")
        return data
    except Exception as e:
        return ZapUnavailable(f"沒有 ZAP 彙整結果（{path}：{type(e).__name__}）")


def main(argv: typing.Sequence[str] = ()) -> int:
    """命令列薄殼：讀環境變數與暫存檔 → run_probes → 寫出 g5-gate.json 與寫出／刪除 g5-api-probes.sarif。
    argv 預設為空（不讀 sys.argv：unittest 底下 sys.argv 是 unittest 自己的參數）；只有 __main__ 傳入 sys.argv[1:]。
    -h／--help → 印用法、exit 0；不認得的參數 → exit 2。兩者都在任何副作用（建立 reports/、讀 token、送探針）之前結束（#417）。"""
    ap = argparse.ArgumentParser(prog="g5_api_probes.py", description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    try:
        ap.parse_args(list(argv))   # 不認得的參數 → stderr 寫明、exit 2
    except SystemExit as e:         # 與 fetch_gitleaks、env_guard 相同：main 回傳退出碼，不拋出
        return e.code
    started = datetime.datetime.now(datetime.timezone.utc)
    reports = pathlib.Path("reports")
    reports.mkdir(exist_ok=True)
    policy_root = pathlib.Path(os.environ.get("VIBESEC_CONFIG", "vibesec.yaml")).resolve().parent
    target_url = os.environ.get("VIBESEC_TARGET_URL")
    token_dir = os.environ.get("VIBESEC_TOKEN_DIR", "")
    auth_error = _read_token_file(token_dir, "auth-error")
    raw_notes = _read_token_file(token_dir, "auth-notes")
    auth_notes = tuple(ln.strip() for ln in (raw_notes or "").splitlines() if ln.strip())
    tokens = ProbeTokens(
        token_a=_read_token_file(token_dir, "a") if os.environ.get("HAS_A") == "true" else None,
        token_b=_read_token_file(token_dir, "b") if os.environ.get("HAS_B") == "true" else None,
        auth_error=auth_error,
        auth_notes=auth_notes,
    )
    zap_arg = _load_zap_file(reports / "g5-zap.json") if target_url else None

    outcome, recorded_cov = _execute_probes(
        G5Request(
            target_url=target_url,
            policy_root=policy_root,
            tokens=tokens,
            zap=zap_arg,
            sarif_ref=SARIF_REF,
            started_at=started,
        )
    )
    sarif_path = reports / "g5-api-probes.sarif"
    gate_path = reports / "g5-gate.json"
    # 證據摘錄上限（#510）：寫檔前截短，外部目標的回應不整段進入 artifact 與 Code Scanning
    gate_result.cap_excerpts(outcome.gate, outcome.sarif)
    if outcome.sarif is None:
        gate_result.remove_stale(sarif_path)
        gate_path.write_text(json.dumps(outcome.gate, ensure_ascii=False, indent=2), encoding="utf-8")
        if not target_url:
            print("G5 api-probes: status=incomplete（VIBESEC_TARGET_URL 未設定）")
        else:
            reason = (outcome.gate.get("status_reason") or "").split("；未送出任何探針", 1)[0]
            print(f"G5 api-probes: status=incomplete（{reason}）")
        return 0

    sarif_path.write_text(json.dumps(outcome.sarif, ensure_ascii=False, indent=2), encoding="utf-8")
    gate_path.write_text(json.dumps(outcome.gate, ensure_ascii=False, indent=2), encoding="utf-8")
    fc = outcome.gate["findings_count"]
    print(f"G5 api-probes: status={outcome.gate['status']} blocking={fc['blocking']} advisory={fc['advisory']}")
    print(json.dumps(recorded_cov, ensure_ascii=False))
    return 0


def selftest() -> list[str]:
    """精簡離線自我測試：純編碼／DER SPKI 驗證、控制清單對齊與 CLI 刪舊 SARIF 煙霧測試（完整真值表見 tests/test_g5_probes.py）。"""
    import io, tempfile
    from vibesec_policy import tree_copy

    fails: list[str] = []
    if b64url(b"\xff\xff") != "__8" or b64url(b"") != "":
        fails.append("b64url 應為無填充 urlsafe base64")
    hs = b64url(json.dumps({"alg": "HS256"}).encode())
    if _token_alg(f"{hs}.x.y") != "HS256" or _token_alg("not-a-jwt") != "":
        fails.append("_token_alg 應回大寫 alg，壞 token 回空字串")
    try:
        n, e = (0xC0DE_1234_5678_90AB_CDEF << 1024) | 0xF00D, 65537
        pem = _spki_pem(n, e)
        if not (pem.startswith(b"-----BEGIN PUBLIC KEY-----\n") and pem.rstrip().endswith(b"-----END PUBLIC KEY-----")):
            fails.append("_spki_pem 應輸出 PEM 封裝的 SubjectPublicKeyInfo")
        der = base64.b64decode(b"".join(pem.split(b"\n")[1:-2]))
        if der[0] != 0x30:
            fails.append("_spki_pem DER 最外層應為 SEQUENCE")

        def tlv(b: bytes, idx: int) -> tuple[int, bytes, int]:
            tag, ln, idx = b[idx], b[idx + 1], idx + 2
            if ln & 0x80:
                width = ln & 0x7F
                ln = int.from_bytes(b[idx : idx + width], "big")
                idx += width
            return tag, b[idx : idx + ln], idx + ln

        _, spki, _ = tlv(der, 0)
        _, _, j = tlv(spki, 0)
        t, bits, _ = tlv(spki, j)
        _, rsapub, _ = tlv(bits[1:], 0)
        tn, nb, nxt = tlv(rsapub, 0)
        te, eb, _ = tlv(rsapub, nxt)
        if (t, tn, te) != (0x03, 0x02, 0x02) or int.from_bytes(nb, "big") != n or int.from_bytes(eb, "big") != e:
            fails.append("_spki_pem 的 DER 解回的 n／e 應與輸入一致")
        if nb[0] != 0x00:
            fails.append("_spki_pem 應為最高位元為 1 的 modulus 補 0x00")
    except Exception as ex:
        fails.append(f"_spki_pem 應可產生合法 DER：{ex}")

    # 逐條路徑檢查的採計（#492）：全部 404 → untested；全部 200 且乾淨 → pass；5xx 但有 stack trace → fail
    for cid, pred, desc in (("cors_reflect_origin", CORS_COUNTED, " 2xx"),
                            ("debug_stacktrace", STACKTRACE_COUNTED, " 2xx、400、422 或 500")):
        for label, results, hits, want in (("全部 404", [("/a", 404), ("/b", 404)], [], "untested"),
                                           ("全部 200 且乾淨", [("/a", 200), ("/b", 200)], [], "pass"),
                                           ("200 與 404 混合", [("/a", 200), ("/b", 404)], [], "pass"),
                                           ("5xx 有命中", [("/a", 502), ("/b", 404)], ["/a"], "fail"),
                                           ("502／503 不採計", [("/a", 502), ("/b", 503)], [], "untested")):
            sess = object.__new__(_ProbeSession)
            sess.coverage, sess.coverage_reasons, sess.findings = {}, {}, []
            sess.add = lambda *a, s=sess: s.findings.append(a)
            sess._swept(cid, "api_paths", results, hits, rule_id="x", level="warning", finding="f", clean="c",
                        counted=pred, counted_desc=desc)
            if sess.coverage.get(cid) != want:
                fails.append(f"{cid}：{label} 應記 {want}（得到 {sess.coverage.get(cid)}）")
    # 乾淨的 500：stack trace 採計（輸入進了應用程式、出錯也沒外洩），CORS 不採計（錯誤頁的標頭不是 handler 的回應）
    if not STACKTRACE_COUNTED(500) or CORS_COUNTED(500):
        fails.append("乾淨的 500 應採計為 debug_stacktrace 的證據、不採計為 cors_reflect_origin 的證據")

    if sorted(EXEC_ORDER) != sorted((*CHECKS, *ZAP_SCANS)) or len(set(EXEC_ORDER)) != len(EXEC_ORDER):
        fails.append(f"EXEC_ORDER 應與 CHECKS＋ZAP_SCANS 是同一組控制（得到 {EXEC_ORDER}）")
    declared = _g5_config(DEFAULT_ROOT).get("checks")
    if list(CHECKS) != list(declared or []):
        fails.append(f"CHECKS 應與 vibesec.yaml gates.g5_dast_api.checks 相同（得到 {CHECKS}、{declared}）")

    # CLI 薄殼煙霧測試：固定 mode 副本，缺 VIBESEC_TARGET_URL 時刪掉舊 SARIF 並寫出 incomplete g5-gate.json
    cwd0 = os.getcwd()
    env0 = dict(os.environ)
    try:
        with tree_copy("mode: shadow") as pinned_root, tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            os.chdir(d)
            (pathlib.Path(d) / "reports").mkdir()
            stale = pathlib.Path(d) / "reports/g5-api-probes.sarif"
            stale.write_text('{"stale": true}', encoding="utf-8")
            os.environ.clear()
            os.environ["VIBESEC_CONFIG"] = str(pinned_root / "vibesec.yaml")
            rc = main()
            gate_file = pathlib.Path(d) / "reports/g5-gate.json"
            if rc != 0 or stale.exists() or not gate_file.is_file():
                fails.append(f"CLI 缺目標時應 exit 0、刪舊 SARIF 並寫出 g5-gate.json（rc={rc}, stale={stale.exists()}）")
            # #510：寫檔前截短證據摘錄（目標回應不得整段進入 artifact 與 Code Scanning）。以替身的 _execute_probes
            # 回傳超長的 reason／message，確認寫出的兩個檔案都截短
            long_ = "R" * (gate_result.EXCERPT_LIMIT * 5)
            fake_gate = {"status": "fail", "status_reason": long_, "findings_count": {"blocking": 1, "advisory": 0},
                         "coverage": [{"control_id": "ASVS5-V8.2", "state": "fail", "reason": long_}]}
            fake_sarif = gate_result.sarif({"name": "t", "version": "1"}, [], [{"ruleId": "r", "message": {"text": long_}}])
            real = globals()["_execute_probes"]
            globals()["_execute_probes"] = lambda *a, **k: (G5Outcome(fake_gate, fake_sarif, (), {}), {})
            try:
                os.environ["VIBESEC_TARGET_URL"] = "http://127.0.0.1:8000"
                main()
            finally:
                globals()["_execute_probes"] = real
            g = json.loads(gate_file.read_text(encoding="utf-8"))
            sr = json.loads((pathlib.Path(d) / "reports/g5-api-probes.sarif").read_text(encoding="utf-8"))
            lens = (len(g["coverage"][0]["reason"]), len(sr["runs"][0]["results"][0]["message"]["text"]), len(g["status_reason"]))
            if lens[0] > gate_result.EXCERPT_LIMIT + 30 or lens[1] > gate_result.EXCERPT_LIMIT + 30 \
                    or lens[2] > 4 * gate_result.EXCERPT_LIMIT + 30:
                fails.append(f"CLI 寫出的 g5-gate.json／SARIF 應截短證據摘錄（#510；長度 {lens}）")
    finally:
        os.chdir(cwd0)
        os.environ.clear()
        os.environ.update(env0)

    # 命令列參數（#417）：-h／--help 只印用法、exit 0；不認得的參數 exit 2。兩者都在任何副作用之前結束：
    # main 第一步就建立 reports/、之後才送探針，所以「沒有 reports/」即「沒有寫檔、沒有送出探針」。
    # 目標用 TEST-NET（192.0.2.1，不在允許清單）：紅燈時就算照常執行也送不出去
    for argv, want_rc, want_usage in ((["--help"], 0, True), (["-h"], 0, True), (["--bogus"], 2, False)):
        try:
            with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                os.chdir(d)
                os.environ.clear()   # 不沿用開發者環境的 VIBESEC_CONFIG、HAS_A、VIBESEC_TOKEN_DIR
                os.environ["VIBESEC_TARGET_URL"] = "http://192.0.2.1:8000"
                try:
                    rc = main(argv)
                except SystemExit as e:   # main 要回傳退出碼、不拋出（與 fetch_gitleaks、env_guard 相同）
                    rc = f"SystemExit {e.code}"
                made = (pathlib.Path(d) / "reports").exists()
            usage = "VIBESEC_TARGET_URL" in out.getvalue() and "g5-gate.json" in out.getvalue()
            if rc != want_rc or made or (want_usage and not usage) or (want_rc == 2 and not err.getvalue().strip()):
                fails.append(f"CLI {' '.join(argv)} → exit {want_rc}、不建立 reports/（不寫檔、不送探針）"
                             f"{'、stdout 印出用法' if want_usage else '、stderr 寫明'}（得到 exit {rc}、reports/ {'有' if made else '無'}"
                             f"{'、用法 ' + ('有' if usage else '無') if want_usage else ''}）")
        except Exception as ex:   # 紅燈要是 FAIL、不是崩潰（例如 main 還不收 argv）
            fails.append(f"CLI {' '.join(argv)} 不得丟出例外：{type(ex).__name__}: {ex}")
        finally:
            os.chdir(cwd0)
            os.environ.clear()
            os.environ.update(env0)
    # __main__ 要把 sys.argv[1:] 交給 main（程序內呼叫測不到這一段）：實際以子程序執行 --help。
    # 環境只給 TEST-NET 目標與 PATH：就算 __main__ 漏傳參數、照常執行，也送不出去
    import subprocess
    with tempfile.TemporaryDirectory() as d:
        try:
            r = subprocess.run([sys.executable, "-X", "utf8", "-I", str(pathlib.Path(__file__).resolve()), "--help"], cwd=d,
                               env={"PATH": os.environ.get("PATH", ""), "VIBESEC_TARGET_URL": "http://192.0.2.1:8000"},
                               capture_output=True, text=True, encoding="utf-8", timeout=120)
            rc, made = r.returncode, (pathlib.Path(d) / "reports").exists()
        except Exception as ex:
            rc, made = f"{type(ex).__name__}: {ex}", None
        if rc != 0 or made:
            fails.append(f"命令列執行 --help → exit 0、不建立 reports/（得到 exit {rc}、reports/ {made}）")
    return fails


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:   # selftest 帶多餘參數 → 交給 main，exit 2（#417）
        _fails = selftest()
        print("selftest 通過" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        for _f in _fails:
            print("FAIL", _f)
        sys.exit(1 if _fails else 0)
    sys.exit(main(sys.argv[1:]))
