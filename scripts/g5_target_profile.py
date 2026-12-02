#!/usr/bin/env python3
"""G5 受測服務宣告（target profile）的 loader（#319、ADR 0005）。

宣告檔 config/g5-targets.yaml 放在受信任樹，受 CODEOWNERS 保護；不由受測方提供（例如不讀 /.well-known/）。
鍵是正規化後的 origin（scheme://host:port），必須完全相同才算對上：不用萬用字元，也不做後綴比對。
宣告只描述「怎麼測」：允許清單仍只由 config/targets.yaml 與 target_guard 決定，宣告不能讓目標變成允許。

  load_target_profile(root, target_url) → TargetProfile | NoProfile | InvalidProfile
  file_problems(root)                   → 宣告檔的問題清單（validate.py 用；空清單＝合法）
  legacy_protected_paths(cfg)           → vibesec.yaml 仍出現 protected_paths 的位置（validate.py 用）
"""
from __future__ import annotations
import dataclasses, json, pathlib, sys, types, typing

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from target_guard import parse_origin  # noqa: E402
import yaml  # noqa: E402

PROFILE_REL: typing.Final[str] = "config/g5-targets.yaml"
SCHEMA_REL: typing.Final[str] = "schemas/g5-target.schema.json"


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
class TargetProfile:
    origin: str
    name: str
    checks: typing.Mapping[str, typing.Any]

    def declaration(self, check: str) -> NotApplicable | typing.Mapping[str, typing.Any] | None:
        """check 的宣告：NotApplicable、宣告內容，或 None（未宣告）。"""
        decl = self.checks.get(check)
        if decl is None:
            return None
        if "not_applicable" in decl:
            return NotApplicable(decl["not_applicable"].strip())
        return decl

    def bola_resources(self) -> tuple[BolaResource, ...] | NotApplicable | None:
        decl = self.declaration("bola_idor")
        if decl is None or isinstance(decl, NotApplicable):
            return decl
        return tuple(BolaResource(path=r["path"], owner=r["owner"], owner_marker=r.get("owner_marker"))
                     for r in decl["resources"])

    def protected_paths(self) -> tuple[str, ...] | NotApplicable | None:
        decl = self.declaration("session_check")
        if decl is None or isinstance(decl, NotApplicable):
            return decl
        return tuple(decl["protected_paths"])

    def undeclared_reason(self, check: str) -> str:
        return f"未宣告：{self.origin} 的受測服務宣告沒有列 {check}（{PROFILE_REL}）"


@dataclasses.dataclass(frozen=True)
class NoProfile:
    """目標沒有宣告；origin 是正規化後的目標 origin（目標 URL 無法解析時為 None）。
    與 TargetProfile 有同名的查詢方法，一律回傳 None（未宣告），呼叫端不必分辨兩者。"""
    origin: str | None

    def declaration(self, check: str) -> None:
        return None

    def bola_resources(self) -> None:
        return None

    def protected_paths(self) -> None:
        return None

    def undeclared_reason(self, check: str) -> str:
        return f"未宣告：{PROFILE_REL} 沒有 {self.origin or '（無法解析的目標 URL）'} 的受測服務宣告"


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


def _read(root: pathlib.Path) -> tuple[dict | None, list[str]]:
    """讀宣告檔並驗證；回傳 (內容, 問題清單)。有問題時內容為 None。"""
    root = pathlib.Path(root)
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None, ["jsonschema 未安裝，無法驗證受測服務宣告"]
    try:
        raw = (root / PROFILE_REL).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return None, [f"{PROFILE_REL} 讀不到（{type(e).__name__}）"]
    try:
        loader = _UniqueKeyLoader(raw)   # 同 yaml.safe_load 的流程，只多了重複鍵檢查
        try:
            data = loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError as e:
        return None, [f"{PROFILE_REL} 無法解析（{str(e).splitlines()[0] if str(e) else type(e).__name__}）"]
    try:
        schema = json.loads((root / SCHEMA_REL).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except Exception as e:  # noqa: BLE001 — 讀不到、不是 JSON、不是合法 schema 都一樣：無法判定宣告是否合法
        return None, [f"{SCHEMA_REL} 無法使用（{type(e).__name__}）"]
    problems = [f"{PROFILE_REL} 不符 schema：{e.message} @ {list(e.absolute_path)}"
                for e in sorted(Draft202012Validator(schema).iter_errors(data), key=str)]
    if not problems:
        for key in data["targets"]:
            if canonical_origin(key) != key:
                problems.append(f"{PROFILE_REL} 的鍵 {key!r} 不是正規化後的 origin（應為 {canonical_origin(key)!r}）")
    return (None, problems) if problems else (data, [])


def file_problems(root: pathlib.Path) -> list[str]:
    """宣告檔的問題清單（validate.py 用）；空清單＝合法。"""
    return _read(root)[1]


def load_target_profile(root: pathlib.Path, target_url: str | None) -> ProfileLookup:
    """受信任樹 root 裡、目標 target_url 的宣告。宣告檔有任何問題 → InvalidProfile（不論問題是否在這個目標的那一筆）。"""
    data, problems = _read(root)
    if problems:
        return InvalidProfile("；".join(problems))
    origin = canonical_origin(target_url)
    entry = data["targets"].get(origin) if origin is not None else None
    if entry is None:
        return NoProfile(origin)
    return TargetProfile(origin=origin, name=entry["name"], checks=types.MappingProxyType(dict(entry["checks"])))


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
