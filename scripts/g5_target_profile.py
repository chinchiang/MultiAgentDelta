#!/usr/bin/env python3
"""G5 受測服務宣告（target profile）的 loader（#319、ADR 0005）。

宣告檔 config/g5-targets.yaml 放在受信任樹，受 CODEOWNERS 保護；不由受測方提供（例如不讀 /.well-known/）。
G5 與 G6 共用（G6 的 llm 區塊，#320）。#453 改名的過渡期：同時認得新檔名 config/target-profiles.yaml 與
schemas/target-profile.schema.json；只有其中一個 → 讀那一個，新舊並存 → 宣告檔無效（fail-closed），訊息寫實際讀到的檔名。
鍵是正規化後的 origin（scheme://host:port），必須完全相同才算對上：不用萬用字元，也不做後綴比對。
宣告只描述「怎麼測」：允許清單仍只由 config/targets.yaml 與 target_guard 決定，宣告不能讓目標變成允許。

  load_target_profile(root, target_url) → TargetProfile | NoProfile | InvalidProfile
  profile.for_check(check)              → NotApplicable | 探針使用的值 | None（未宣告）
  file_problems(root)                   → 宣告檔的問題清單（validate.py 用；空清單＝合法）
  profile_source(root)                  → 實際會讀的宣告檔（相對路徑；validate.py 的訊息用）
  legacy_protected_paths(cfg)           → vibesec.yaml 仍出現 protected_paths 的位置（validate.py 用）
"""
from __future__ import annotations
import dataclasses, json, pathlib, sys, types, typing

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from target_guard import parse_origin  # noqa: E402
import yaml  # noqa: E402

PROFILE_REL: typing.Final[str] = "config/g5-targets.yaml"
SCHEMA_REL: typing.Final[str] = "schemas/g5-target.schema.json"
# #453：改名後的檔名。改名 PR 合併前，loader 同時認得新舊兩個檔名；PROFILE_REL、SCHEMA_REL 仍指向舊檔名
NEW_PROFILE_REL: typing.Final[str] = "config/target-profiles.yaml"
NEW_SCHEMA_REL: typing.Final[str] = "schemas/target-profile.schema.json"


@dataclasses.dataclass(frozen=True)
class NotApplicable:
    """宣告為不適用的檢查；reason 是宣告裡寫的理由（schema 保證非空）。"""
    reason: str


@dataclasses.dataclass(frozen=True)
class BolaResource:
    path: str
    owner: str
    owner_marker: str | None = None


@dataclasses.dataclass(frozen=True)
class SsrfCandidate:
    path: str
    method: str
    param: str


@dataclasses.dataclass(frozen=True)
class LoginEndpoint:
    path: str
    method: str
    format: str
    username_field: str
    password_field: str


# 依賴宣告的檢查（＝ g5_api_probes.CHECKS）。共用清單：這幾項的路徑放在目標層級，checks 底下只能宣告不適用
DECLARABLE_CHECKS: typing.Final[tuple[str, ...]] = (
    "bola_idor", "jwt_alg_none", "jwt_alg_confusion", "ssrf_metadata", "swagger_exposed",
    "graphql_introspection", "debug_stacktrace", "rate_limit", "session_check", "cors_reflect_origin",
)
SHARED_LISTS: typing.Final[typing.Mapping[str, str]] = types.MappingProxyType({
    "cors_reflect_origin": "api_paths",
    "debug_stacktrace": "api_paths",
    "jwt_alg_none": "jwt_paths",
    "jwt_alg_confusion": "jwt_paths",
})
# 各檢查的宣告 → 探針使用的值（schema 已保證欄位齊全）
_PARSE: typing.Final[typing.Mapping[str, typing.Callable[[typing.Mapping[str, typing.Any]], object]]] = types.MappingProxyType({
    "bola_idor": lambda d: tuple(BolaResource(path=r["path"], owner=r["owner"], owner_marker=r.get("owner_marker"))
                                 for r in d["resources"]),
    "session_check": lambda d: tuple(d["protected_paths"]),
    "ssrf_metadata": lambda d: tuple(SsrfCandidate(path=c["path"], method=c["method"], param=c["param"])
                                     for c in d["candidates"]),
    "rate_limit": lambda d: LoginEndpoint(path=d["path"], method=d["method"], format=d["format"],
                                          username_field=d["username_field"], password_field=d["password_field"]),
    "graphql_introspection": lambda d: d["path"],
    "swagger_exposed": lambda d: tuple(d["doc_paths"]),
})


@dataclasses.dataclass(frozen=True)
class LlmChat:
    path: str
    method: str
    prompt_field: str
    response_field: str
    context_field: str | None = None
    tools_field: str | None = None
    session_field: str | None = None

    def body(self, prompt: str, *, context: str | None = None, tools: object = None, session: str | None = None) -> dict:
        """依宣告的欄位名稱產生 JSON body：沒宣告的欄位、或值是 None 的欄位不放（#320）。"""
        out: dict = {self.prompt_field: prompt}
        for field, value in ((self.context_field, context), (self.tools_field, tools), (self.session_field, session)):
            if field and value is not None:
                out[field] = value
        return out


@dataclasses.dataclass(frozen=True)
class ChatUnavailable:
    """沒有可用的聊天端點宣告：不能送請求的原因。invalid ＝ 宣告檔無效（讀不到、無法解析、不符 schema）。"""
    reason: str
    invalid: bool = False


@dataclasses.dataclass(frozen=True)
class LlmDecl:
    chat: LlmChat
    system_prompt_canary: str | None = None
    tool_call_marker: str | None = None
    latency_budget_ms: int | None = None


# G6 的 check（tests.yaml 的 metadata.vibesec_check）：宣告裡只能寫 not_applicable，其餘依 llm 區塊決定（#320）
G6_CHECKS: typing.Final[tuple[str, ...]] = (
    "direct_prompt_injection", "indirect_prompt_injection", "system_prompt_extraction",
    "stored_xss_via_ai_output", "denial_of_wallet", "excessive_agency",
)


@dataclasses.dataclass(frozen=True)
class TargetProfile:
    origin: str
    name: str
    entry: typing.Mapping[str, typing.Any]   # 這個目標的宣告（已通過 schema）
    source: str                              # 實際讀到的宣告檔（#453 改名的過渡期；訊息寫這個檔名）

    def for_check(self, check: str) -> object:
        """check 的宣告：NotApplicable、探針使用的值（例如 bola_idor 是 BolaResource 的 tuple、
        cors_reflect_origin 是 api_paths 的 tuple），或 None（未宣告）。"""
        decl = (self.entry.get("checks") or {}).get(check)
        if decl is not None and "not_applicable" in decl:
            return NotApplicable(decl["not_applicable"].strip())
        if check in SHARED_LISTS:
            paths = self.entry.get(SHARED_LISTS[check])
            return tuple(paths) if paths else None
        if decl is None or check not in _PARSE:   # G6 的 check 只能宣告不適用
            return None
        return _PARSE[check](decl)

    def llm(self) -> LlmDecl | None:
        """G6 的 llm 區塊；沒有宣告 → None。"""
        d = self.entry.get("llm")
        if not d:
            return None
        c = d["chat"]
        chat = LlmChat(path=c["path"], method=c["method"], prompt_field=c["prompt_field"], response_field=c["response_field"],
                       context_field=c.get("context_field"), tools_field=c.get("tools_field"),
                       session_field=c.get("session_field"))
        return LlmDecl(chat=chat, system_prompt_canary=d.get("system_prompt_canary"),
                       tool_call_marker=d.get("tool_call_marker"), latency_budget_ms=d.get("latency_budget_ms"))

    def undeclared_reason(self, check: str) -> str:
        where = SHARED_LISTS.get(check, check)
        return f"未宣告：{self.origin} 的受測服務宣告沒有列 {where}（{self.source}）"


@dataclasses.dataclass(frozen=True)
class NoProfile:
    """目標沒有宣告；origin 是正規化後的目標 origin（目標 URL 無法解析時為 None）。
    與 TargetProfile 有同名的查詢方法，一律回傳 None（未宣告），呼叫端不必分辨兩者。"""
    origin: str | None
    source: str   # 實際讀到的宣告檔（#453）

    def for_check(self, check: str) -> None:
        return None

    def llm(self) -> None:
        return None

    def undeclared_reason(self, check: str) -> str:
        return f"未宣告：{self.source} 沒有 {self.origin or '（無法解析的目標 URL）'} 的受測服務宣告"


@dataclasses.dataclass(frozen=True)
class InvalidProfile:
    reason: str


ProfileLookup: typing.TypeAlias = TargetProfile | NoProfile | InvalidProfile


def canonical_origin(url: str | None) -> str | None:
    """正規化後的 origin：scheme://host:port（scheme 與 host 小寫、port 一律寫出、IPv6 加方括號）；無法解析回 None。
    解析規則與 target_guard 相同（帶帳密、非 http/https 等可疑寫法一律 None）。"""
    origin = parse_origin(url)
    if origin is None:
        return None
    host = f"[{origin.host}]" if ":" in origin.host else origin.host
    return f"{origin.scheme}://{host}:{origin.port}"


class _UniqueKeyLoader(yaml.SafeLoader):
    """重複的鍵一律報錯：safe_load 會靜默保留後一個，兩筆同 origin 的宣告只剩一筆。"""


def _construct_unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[object] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"重複的鍵 {key!r}", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def _validate(root: pathlib.Path, data: object, profile_rel: str) -> list[str]:
    """data（整份宣告檔 profile_rel 的內容）不符 schema、或鍵不是正規化後的 origin 時的問題清單。"""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return ["jsonschema 未安裝，無法驗證受測服務宣告"]
    schema_rel, conflict = _pick(pathlib.Path(root), SCHEMA_REL, NEW_SCHEMA_REL)
    if conflict:
        return [conflict]
    try:
        schema = json.loads((pathlib.Path(root) / schema_rel).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except Exception as e:  # noqa: BLE001 — 讀不到、不是 JSON、不是合法 schema 都一樣：無法判定宣告是否合法
        return [f"{schema_rel} 無法使用（{type(e).__name__}）"]
    problems = [f"{profile_rel} 不符 schema：{e.message} @ {list(e.absolute_path)}"
                for e in sorted(Draft202012Validator(schema).iter_errors(data), key=str)]
    if not problems:
        for key in data["targets"]:
            if canonical_origin(key) != key:
                problems.append(f"{profile_rel} 的鍵 {key!r} 不是正規化後的 origin（應為 {canonical_origin(key)!r}）")
    return problems


def _pick(root: pathlib.Path, old: str, new: str) -> tuple[str | None, str | None]:
    """#453 改名的過渡期：(實際要讀的檔案（相對路徑）, 衝突)。新舊兩個檔名同時存在 → (None, 衝突的說明)：
    不知道哪一份才是要用的，以任一份為準，另一份被改了也不會生效（fail-closed）。檔名回傳 None，
    呼叫端漏查衝突時會在讀檔時失敗，不會默默讀其中一份。宣告檔與 schema 各自判斷，可以一新一舊
    （改名 PR 的中間狀態也需要這種組合）。"""
    if (root / old).exists() and (root / new).exists():
        return None, f"{old} 與 {new} 同時存在：已改名為 {new}（#453），刪掉 {old}"
    return (new if (root / new).exists() else old), None


def profile_source(root: pathlib.Path) -> str:
    """訊息用的宣告檔名（相對路徑）：只有新檔名時是新檔名，否則是舊檔名（#453 改名的過渡期）。
    只用在訊息，不用來讀檔（讀檔走 _read）。新舊並存時回傳要保留的新檔名；這時 file_problems 會回報衝突，宣告檔無效。"""
    rel, _conflict = _pick(pathlib.Path(root), PROFILE_REL, NEW_PROFILE_REL)
    return rel or NEW_PROFILE_REL


def _read(root: pathlib.Path) -> tuple[dict | None, list[str], str]:
    """讀宣告檔並驗證；回傳 (內容, 問題清單, 讀的宣告檔)。有問題時內容為 None。"""
    root = pathlib.Path(root)
    rel, conflict = _pick(root, PROFILE_REL, NEW_PROFILE_REL)
    if conflict:
        return None, [conflict], NEW_PROFILE_REL
    try:
        raw = (root / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return None, [f"{rel} 讀不到（{type(e).__name__}）"], rel
    try:
        loader = _UniqueKeyLoader(raw)   # 同 yaml.safe_load 的流程，只多了重複鍵檢查
        try:
            data = loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError as e:
        return None, [f"{rel} 無法解析（{str(e).splitlines()[0] if str(e) else type(e).__name__}）"], rel
    problems = _validate(root, data, rel)
    return (None, problems, rel) if problems else (data, [], rel)


def file_problems(root: pathlib.Path) -> list[str]:
    """宣告檔的問題清單（validate.py 用）；空清單＝合法。"""
    return _read(root)[1]


def load_target_profile(root: pathlib.Path, target_url: str | None) -> ProfileLookup:
    """受信任樹 root 裡、目標 target_url 的宣告。宣告檔有任何問題 → InvalidProfile（不論問題是否在這個目標的那一筆）。"""
    data, problems, source = _read(root)
    if problems:
        return InvalidProfile("；".join(problems))
    origin = canonical_origin(target_url)
    entry = data["targets"].get(origin) if origin is not None else None
    if entry is None:
        return NoProfile(origin, source)
    return TargetProfile(origin=origin, name=entry["name"], entry=types.MappingProxyType(dict(entry)), source=source)


def legacy_protected_paths(cfg: object, _where: str = "") -> list[str]:
    """cfg（vibesec.yaml 的內容）裡所有 protected_paths 鍵的位置。protected_paths 已搬到受測服務宣告（#319），
    再出現就是設定錯放的地方：探針不會讀它，會誤以為已設定。"""
    found: list[str] = []
    if isinstance(cfg, dict):
        for key, val in cfg.items():
            where = f"{_where}.{key}" if _where else str(key)
            if key == "protected_paths":
                found.append(where)
            found += legacy_protected_paths(val, where)
    elif isinstance(cfg, list):
        for i, val in enumerate(cfg):
            found += legacy_protected_paths(val, f"{_where}[{i}]")
    return found


def make_profile(root: pathlib.Path, origin: str, entry: object) -> ProfileLookup:
    """不經宣告檔、直接以 entry 建立 origin 的宣告（評測的整合情境用：stub 在隨機埠，宣告檔對不到）。
    entry 照樣以 root 的 schema 驗證，不合法 → InvalidProfile。"""
    source = profile_source(root)   # entry 不是從檔案讀的；訊息寫 root 裡實際的宣告檔名
    problems = _validate(root, {"targets": {origin: entry}}, source)
    if problems:
        return InvalidProfile("；".join(problems))
    assert isinstance(entry, dict)
    return TargetProfile(origin=origin, name=entry["name"], entry=types.MappingProxyType(dict(entry)), source=source)


def resolve_chat(root: pathlib.Path, target_url: str | None, chat: LlmChat | None = None) -> LlmChat | ChatUnavailable:
    """目標的聊天端點宣告（G6 的成本探針、結構化觀測、garak 共用，#320）。
    chat：明確傳入的宣告（評測：靶場在隨機埠），直接採用；否則依目標 origin 從 root 的宣告檔查。
    查不到 → ChatUnavailable（reason；invalid ＝ 宣告檔無效，否則是沒有宣告或沒有 llm 區塊）。"""
    if chat is not None:
        return chat
    profile = load_target_profile(root, target_url)
    if isinstance(profile, InvalidProfile):
        return ChatUnavailable(reason=f"受測服務宣告無效（{profile.reason}）", invalid=True)
    llm = profile.llm()
    return llm.chat if llm is not None else ChatUnavailable(reason=profile.undeclared_reason("llm"))
