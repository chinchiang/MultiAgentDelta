#!/usr/bin/env python3
"""清單與鎖定檔解析：快篩（g1_slopcheck）與 SBOM 核對（g1_sbom）共用同一份「哪些檔案是清單、裡面釘選了哪些套件」的認定。

行程內、只用標準函式庫、沒有全域狀態：不連網、不呼叫 git、不讀政策（#262，#260 的 S1）。
介面：
  parse_manifest(paths, *, root) -> Parsed   檔案內容 → 套件條目；無法解析、非 registry 來源、無解析器的清單都回報，
                                               不靜默略過（AGENTS.md 規則 2：拿不到證據就是未完成，不是通過）
  classify(path, *, view)        -> Classified  這個路徑算不算清單、有沒有解析器、是不是鎖定檔
  pep508(req)                                  PEP 508 需求字串 → (名稱, 鎖定版本)
  read_text(path)                              清單／規則檔的文字：UTF-8（可含 BOM）或含 BOM 的 UTF-16；讀不到、無法解碼、
                                               含 NUL → TextUnreadable（#311，以前 errors="ignore" 靜默丟掉位元組）

分類有兩個檢視：view="screen" 是快篩選檔（含未釘選清單如 package.json、pyproject.toml、Pipfile、setup.py／setup.cfg，以及全部鎖定檔），
view="sbom" 是 SBOM 核對（只看鎖定檔，不看 setup.py／setup.cfg／Pipfile）。兩者對尚無解析器的鎖定檔（bun.lock、bun.lockb、
Pipfile.lock、pdm.lock、pylock*.toml）一致標為 unparsed（#269），對 UNSUPPORTED_ECOSYSTEMS 的檔案一致標為
unsupported（#316、#398）。
"""
from __future__ import annotations
import json, re
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------- 分類

# requirements 檔：檔名含 requirements 的 .txt（requirements-dev.txt、locks/python-requirements.txt），或 requirements/ 目錄下的
# .txt（requirements/base.txt）。選檔與解析共用這一條：以前選檔對整段路徑比對、解析只看檔名，requirements/base.txt
# 被選進來卻一個套件都沒查，G1 照樣 pass。
REQUIREMENTS_RE = re.compile(r'(?:[^/]*requirements[^/]*|(?:^|/)requirements/(?:[^/]+/)*[^/]+)\.txt$')
# SBOM 核對看的是「鎖定檔」（與 REQUIREMENTS_RE 一致：檔名含 requirements 的 .txt（locks/python-requirements.txt），
# 或 requirements/ 目錄下的 .txt（requirements/base.txt））；LOCKFILE_RE 與 LOCK_UNPARSED_RE 兩條原樣取自 g1_sbom.py 重構前的 LOCKFILE 與 UNPARSED
LOCKFILE_RE = re.compile(r"(?:(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|uv\.lock|poetry\.lock)"
                         r"|[^/]*requirements[^/]*\.txt|(?:^|/)requirements/(?:[^/]+/)*[^/]+\.txt)$")
# npm／PyPI 生態系中尚無解析器的鎖定檔：裡面釘選的套件無法逐一核對是否出現在 SBOM，快篩亦無法逐一檢查套件 → incomplete（不是 pass，#269）。
_NEW_UNPARSED_LOCKS = r"(?:bun\.lockb?|pdm\.lock|pylock(?:\.[^/]+)?\.toml)"
LOCK_UNPARSED_RE = re.compile(rf"(?:^|/)(?:Pipfile\.lock|{_NEW_UNPARSED_LOCKS})$")

MANIFEST_RE = re.compile(r'(package(-lock)?\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile(\.lock)?|setup\.py|setup\.cfg)$'
                         rf'|(?:^|/){_NEW_UNPARSED_LOCKS}$|' + REQUIREMENTS_RE.pattern)
# 有 manifest 樣式但尚無解析器的檔（比對檔名）：其中的套件無法逐一檢查 → incomplete（不是 pass；以前 Pipfile／setup.py／bun.lock／pdm.lock／pylock*.toml 不被當無解析器清單）
UNPARSED_RE = re.compile(r'(Pipfile(\.lock)?|setup\.py|setup\.cfg)$'
                         rf'|^{_NEW_UNPARSED_LOCKS}$')

# npm／PyPI 以外生態系的慣例清單檔（#316）：repo 尚未支援這些生態系，其中的套件沒有被檢查 → 快篩記 incomplete（不是 pass）。
# 只比對慣例檔名（不看內容）。快篩與 SBOM 核對（view="sbom"）都看這份清單（#398）：SBOM 核對無法確認這些檔案釘選的套件都在
# SBOM 裡 → incomplete。以後支援某個生態系時，從這裡移到有解析器的那一類，快篩與 SBOM 核對會同時改變。
UNSUPPORTED_ECOSYSTEMS = (
    ("go", r"go\.mod|go\.sum"),
    ("rust", r"Cargo\.toml|Cargo\.lock"),
    ("maven", r"pom\.xml"),
    ("gradle", r"build\.gradle(?:\.kts)?"),
    ("ruby", r"Gemfile(?:\.lock)?"),
    ("php", r"composer\.(?:json|lock)"),
    ("nuget", r"[^/]+\.csproj|packages\.config|Directory\.Packages\.props"),
    ("deno", r"deno\.jsonc?"),
    ("elixir", r"mix\.exs"),
    ("swift", r"Package\.swift"),
    ("dart", r"pubspec\.yaml"),
    ("conda", r"environment\.ya?ml"),
)
_UNSUPPORTED_RE = [(eco, re.compile(rf"(?:^|/)(?:{pat})$")) for eco, pat in UNSUPPORTED_ECOSYSTEMS]

VIEWS = ("screen", "sbom")


@dataclass(frozen=True)
class Classified:
    kind: str       # "parsed"（有解析器）｜"unparsed"（清單，但尚無解析器）｜"unsupported"（不支援的生態系清單，#316）｜"other"
    is_lock: bool   # 鎖定檔：釘選到確切版本的清單（SBOM 核對用的樣式）
    ecosystem: str | None = None   # kind="unsupported" 時的生態系名稱（例如 go、rust）；其餘為 None


def classify(path, *, view: str = "screen") -> Classified:
    """路徑 → 是不是清單、有沒有解析器、是不是鎖定檔。view 選用哪一組現有樣式（見檔頭）：
    screen＝快篩選檔（MANIFEST_RE／UNPARSED_RE）；sbom＝SBOM 核對（LOCKFILE_RE／LOCK_UNPARSED_RE）。"""
    if view not in VIEWS:
        raise ValueError(f"view 必須是 {VIEWS} 之一：{view!r}")
    s = path if isinstance(path, str) else Path(path).as_posix()
    is_lock, eco = bool(LOCKFILE_RE.search(s)), None
    if view == "sbom":
        kind = "parsed" if is_lock else "unparsed" if LOCK_UNPARSED_RE.search(s) else None
        if kind is None:
            eco = next((e for e, rx in _UNSUPPORTED_RE if rx.search(s)), None)
            kind = "unsupported" if eco else "other"
    elif not MANIFEST_RE.search(s):
        eco = next((e for e, rx in _UNSUPPORTED_RE if rx.search(s)), None)
        kind = "unsupported" if eco else "other"
    else:
        kind = "unparsed" if UNPARSED_RE.search(Path(s).name) else "parsed"
    return Classified(kind, is_lock, eco)


# ---------------------------------------------------------------- 文字讀取（#311）

class TextUnreadable(ValueError):
    """清單或規則檔的文字拿不到：訊息是原因（不含路徑，呼叫端自己加）。"""


_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def read_text(path) -> str:
    """清單與規則檔共用的文字讀取：標準 UTF-8、UTF-8 BOM、含 BOM 的 UTF-16 LE／BE（例如 Windows PowerShell 產出的
    requirements.txt）。下列情況拋 TextUnreadable，呼叫端記未完成（AGENTS.md 規則 2），不靜默略過：
      讀檔 OSError（權限不足、同名目錄、損壞的 symlink）；解碼失敗（非 UTF-8 的亂碼）；
      解碼後含 NUL（無 BOM 的 UTF-16、UTF-32 或二進位檔：照 UTF-8 讀會變成夾著 \x00 的字，套件名稱比對不到）。
    以前一律 read_text(errors="ignore")：UTF-16 的 requirements.txt 解成夾著 NUL 的字，一個套件都抽不出來，快篩照樣 pass。"""
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        raise TextUnreadable(f"讀不到（{type(e).__name__}）") from e
    enc = "utf-8"
    for bom, name in _BOMS:
        if data.startswith(bom):
            enc, data = name, data[len(bom):]
            break
    try:
        text = data.decode(enc)
    except UnicodeDecodeError as e:
        raise TextUnreadable(f"無法以 {enc} 解碼（只支援 UTF-8 與含 BOM 的 UTF-16）") from e
    if "\x00" in text:
        raise TextUnreadable("含 NUL 位元組（無 BOM 的 UTF-16／UTF-32 或二進位檔）")
    return text


# ---------------------------------------------------------------- 回傳形狀

@dataclass(frozen=True)
class Dep:
    eco: str                 # "npm"｜"pypi"
    name: str
    version: str | None      # 鎖定版本；tag／範圍／未釘選為 None
    direct: bool | None      # True＝直接相依；False＝只因其他套件宣告而出現；None＝無法確定，呼叫端一律視同直接（較嚴的一側）
    # requirements*.txt 以 --hash=sha256:<64 hex> 釘選的所有雜湊（小寫、去重）；未釘選或含非 sha256 雜湊時為 ()
    hashes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Parsed:
    entries: tuple[Dep, ...]   # 去重（生態系、名稱小寫、版本）後依首次出現的順序
    bad: tuple[str, ...]       # 無法解析、不是 registry 來源、沒有對應解析器的條目：其中的套件沒有被檢查
    unparsed: tuple[str, ...]  # 被選為清單、但尚無解析器的檔案（依輸入順序、原樣回報輸入路徑）；套件沒有被檢查


# ---------------------------------------------------------------- PEP 508 與 requirements

# PEP 508 需求字串：名稱、可選 extras、版本規格；忽略環境標記（; 之後）
REQ_RE = re.compile(r'^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:===?\s*([0-9][^,;\s]*))?')

# 直接 URL／VCS 來源（pkg @ https://…、git+…、-e git+…）：registry 查不到，不能當成已檢查
URL_REQ = re.compile(r'^(-e\s+)?(git\+|https?:|ssh:|svn\+|hg\+|bzr\+|file:)|\s@\s')


# 本機封存檔（wheel／sdist）：裝的是檔案裡那一份，registry 查不到。_lock_packages 的本地封存檔判定共用同一條
# 副檔名涵蓋 pip／setuptools 認得的 sdist 壓縮格式；結尾的 #egg=、#sha256= 片段不影響判定
ARCHIVE_RE = re.compile(r"\.(whl|zip|egg|tar|tar\.(?:gz|bz2|xz|lz|lzma|z|zst)|tgz|tbz2?|txz|tlz)(?:#.*)?$", re.I)
_REQ_EXTRAS = re.compile(r"\[[^\]]*\]$")


def pep508(req):
    """從 PEP 508 需求字串取出 (名稱, 鎖定版本或 None)。註解／選項／本機目錄回傳 None（略過）；
    URL／VCS 來源與本機封存檔回傳 False（無法以 registry 驗證 → 呼叫端記 incomplete，第四次審視 S-2、#580）。

    本機路徑（pip 接受不帶 ./ 的寫法）以第一個詞判斷：副檔名是封存檔 → False，與 Poetry／uv 的本地封存檔一致；
    其餘含路徑分隔符的是本機目錄（專案自己的程式碼，同 Poetry／uv 的 directory）→ None。兩者都不得拿路徑的
    第一段當套件名稱去查 registry：以前 vendor/evil-1.0.tar.gz 會去 PyPI 查名為 vendor 的套件，
    ./vendor/evil-1.0-py3-none-any.whl 則被靜默略過。"""
    if not isinstance(req, str):
        return None
    req = req.split(";", 1)[0].strip()
    if not req or req.startswith("#"):
        return None
    if URL_REQ.search(req):
        return False
    if req.startswith("-"):
        return None
    first = _REQ_EXTRAS.sub("", req.split()[0])
    if ARCHIVE_RE.search(first):
        return False
    if req.startswith((".", "/")) or "/" in first or "\\" in first:
        return None
    m = REQ_RE.match(req)
    return (m.group(1), m.group(2)) if m else None

# requirements 檔的選項行：以前 pep508 對所有 - 開頭的行回傳 None，-r base.in 引入的套件從頭到尾沒查，
# --index-url／--extra-index-url 指向私有 index 也照樣以公開 PyPI 的結果判定（第五次審查 G1-3）。
REQ_PYPI_INDEXES = {"https://pypi.org/simple", "https://pypi.python.org/simple"}
REQ_INCLUDE = re.compile(r'^(?:-r|--requirement)(?:\s*=\s*|\s+|(?=[^\s-]))(\S+)')
REQ_SOURCE = re.compile(r'^(-i|--index-url|--extra-index-url|-f|--find-links|--no-index)\b(?:\s*=\s*|\s+)?(\S*)')


_HASH_ANY_RE = re.compile(r"--hash=\S+")
_HASH_SHA256_RE = re.compile(r"^--hash=sha256:([0-9a-fA-F]{64})$")


def _join_req_lines(text: str) -> list[str]:
    """依 pip requirements 規則合併反斜線續行（保留每條需求與其所有 --hash=… 選項在同一邏輯行）。"""
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        part = raw.split(" #", 1)[0].strip()
        if not part or part.startswith("#"):
            if buf:
                out.append(buf.strip())
                buf = ""
            continue
        if part.endswith("\\"):
            buf += " " + part[:-1].rstrip()
        else:
            out.append((buf + " " + part).strip())
            buf = ""
    if buf:
        out.append(buf.strip())
    return out


def _extract_req_hashes(line: str) -> tuple[str, tuple[str, ...]]:
    """抽出 --hash=sha256:<64 hex> 雜湊並回傳 (去掉 --hash 後的需求行, 雜湊 tuple)。
    含任何非 sha256 或格式不符的 --hash= 選項時，fail-closed 回傳 ()。"""
    tokens = _HASH_ANY_RE.findall(line)
    cleaned = _HASH_ANY_RE.sub("", line).strip()
    if not tokens:
        return cleaned, ()
    sha256s: list[str] = []
    for tok in tokens:
        m = _HASH_SHA256_RE.match(tok)
        if not m:
            return cleaned, ()
        sha256s.append(m.group(1).lower())
    return cleaned, tuple(dict.fromkeys(sha256s))


def _requirements(path, boundary, ancestors=frozenset()):
    """requirements 檔（含 -r 遞迴引入）→ ([(名稱, 版本, sha256_hashes)], [無法驗證的條目])。
    -r 的檔案相對於引入它的檔案；不存在、超出 boundary（目標專案根目錄）、讀不到或無法解碼、循環引入 → 記入無法驗證。
    循環只看目前遞迴路徑上的祖先（ancestors，#311）：鑽石型引入（requirements.txt 引入 a.txt 與 b.txt，兩者都引入
    common.txt）照常展開，重複的套件由 parse_manifest 去重；以前跨分支共用一個 seen，第二次引入 common.txt 被誤報成循環。
    套件來源不是公開 PyPI（私有／額外 index、find-links、--no-index）→ 記入無法驗證：registry 檢查查的是 PyPI。
    -c／--constraint 只限制版本、不安裝套件，與其他選項一樣略過；--hash=sha256:… 保留於 Dep.hashes 供 G1 驗證 wheel-only 鎖定。"""
    path = Path(path)
    real = path.resolve()
    if real in ancestors:
        return [], [f"{path.name}: -r 循環引入，略過重複的檔案"]
    try:
        text = read_text(path)
    except TextUnreadable as e:
        return [], [f"{path.name}: {e}，其中的套件未檢查"]
    out, bad = [], []
    for line in _join_req_lines(text):
        m = REQ_INCLUDE.match(line)
        if m:
            ref = m.group(1)
            inc = (path.parent / ref).resolve()
            if "$" in ref:
                bad.append(f"{path.name}: -r {ref[:60]}（含環境變數，無法確定引入的檔案）")
            elif boundary not in inc.parents:
                bad.append(f"{path.name}: -r {ref[:60]}（超出目標專案，未檢查）")
            elif not inc.is_file():
                bad.append(f"{path.name}: -r {ref[:60]}（檔案不存在，其中的套件未檢查）")
            else:
                e, b = _requirements(inc, boundary, ancestors | {real})
                out += e; bad += b
            continue
        m = REQ_SOURCE.match(line)
        if m:
            opt, url = m.group(1), m.group(2).rstrip("/")
            if not (opt in ("-i", "--index-url") and url in REQ_PYPI_INDEXES):
                bad.append(f"{path.name}: {line[:80]}（套件來源不是公開 PyPI，registry 檢查不代表實際安裝的套件）")
            continue
        cleaned, hashes = _extract_req_hashes(line)
        x = pep508(cleaned)
        if x:
            out.append((x[0], x[1], hashes))
        elif x is False:
            bad.append(f"{path.name}: {line[:60]}")
    return out, bad


# ---------------------------------------------------------------- pyproject.toml、uv.lock、poetry.lock

def _toml(text):
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        return None
    try:
        return tomllib.loads(text)
    except Exception:
        return None


def _str_list(table, key, where, bad):
    """table[key] 應為字串陣列：缺席 → []；型別不對 → 記入 bad 並回 []（#312：不得當成沒有相依）。"""
    if not isinstance(table, dict) or key not in table:
        return []
    v = table[key]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        bad.append(f"{where}.{key} 不是字串陣列，其中的套件未檢查")
        return []
    return v


def _table(parent, key, where, bad):
    """parent[key] 應為表格（dict）：缺席 → {}；型別不對 → 記入 bad 並回 {}。"""
    v = parent.get(key) if isinstance(parent, dict) else None
    if v is None:
        return {}
    if not isinstance(v, dict):
        bad.append(f"{where + '.' if where else ''}{key} 不是表格，未檢查")
        return {}
    return v


def public_pypi(url) -> bool:
    """公開 PyPI 的 index（simple 或 JSON API，尾端斜線不計）。"""
    return isinstance(url, str) and url.strip().rstrip("/") in _PUBLIC_PYPI


def _pyproject_deps(data):
    """PEP 621 [project]、[dependency-groups]（PEP 735）、[build-system].requires（PEP 518）、uv 與 Poetry 的相依。
    #312：補上建置相依、uv 的 dev-dependencies／override-dependencies，以及非公開來源（Poetry source、uv sources／index、
    index-url／extra-index-url／find-links／no-index）：來源不是公開 PyPI 時 registry 檢查不代表實際安裝的套件 → 記入無法驗證。"""
    reqs, bad = [], []
    proj = data.get("project") or {}
    reqs += proj.get("dependencies") or []
    for group in (proj.get("optional-dependencies") or {}).values():
        reqs += group or []
    for group in (data.get("dependency-groups") or {}).values():
        reqs += [r for r in (group or []) if isinstance(r, str)]   # 略過 {include-group = ...}
    # 建置相依：pip install . 時先從 index 安裝（examples/vulnapp 的 hatchling）；以前不看，換成仿冒名稱也不會被擋
    reqs += _str_list(_table(data, "build-system", "", bad), "requires", "build-system", bad)
    tool = _table(data, "tool", "", bad)
    uv = _table(tool, "uv", "tool", bad)
    reqs += _str_list(uv, "dev-dependencies", "tool.uv", bad)
    reqs += _str_list(uv, "override-dependencies", "tool.uv", bad)   # 覆寫規格會被安裝：等同相依
    for key in ("constraint-dependencies", "build-constraint-dependencies"):
        _str_list(uv, key, "tool.uv", bad)   # 只限制版本、不安裝（同 requirements 的 -c）；型別錯仍記入
    out = []
    for r in reqs:
        x = pep508(r)
        if x:
            out.append(x)
        elif x is False:
            bad.append(str(r))
    # uv 的 index 與來源
    indexes = {}
    raw_idx = uv.get("index", [])
    if not isinstance(raw_idx, list) or not all(isinstance(i, dict) for i in raw_idx):
        bad.append("tool.uv.index 不是表格陣列，未檢查")
        raw_idx = []
    for i in raw_idx:
        if i.get("name") is not None:
            indexes[str(i["name"])] = i.get("url")
        if not public_pypi(i.get("url")):
            bad.append(f"tool.uv.index {i.get('name') or '?'}：{str(i.get('url'))[:80]}（不是公開 PyPI）")
    if "index-url" in uv and not public_pypi(uv["index-url"]):
        bad.append(f"tool.uv.index-url {str(uv['index-url'])[:80]}（不是公開 PyPI）")
    for key in ("extra-index-url", "find-links"):
        if uv.get(key):
            bad.append(f"tool.uv.{key}（額外的套件來源，registry 檢查不代表實際安裝的套件）")
    if uv.get("no-index") is True:
        bad.append("tool.uv.no-index = true（不從 PyPI 安裝，registry 檢查不代表實際安裝的套件）")
    for name, spec in _table(uv, "sources", "tool.uv", bad).items():
        for one in (spec if isinstance(spec, list) else [spec]):
            if not isinstance(one, dict):
                bad.append(f"tool.uv.sources.{name} 不是表格，未檢查"); continue
            # workspace = true（專案自己的 workspace 成員）沒有下列任何鍵，不記入
            kinds = [k for k in ("git", "url", "path") if k in one]
            if kinds:
                bad.append(f"{name}（tool.uv.sources：{', '.join(kinds)}）")
            elif "index" in one and not public_pypi(indexes.get(str(one["index"]))):
                bad.append(f"{name}（tool.uv.sources：index {str(one['index'])[:40]} 不是公開 PyPI 或未宣告）")
    # Poetry
    poetry = _table(tool, "poetry", "tool", bad)
    sources = {"pypi": True, "PyPI": True}
    raw_src = poetry.get("source", [])
    if not isinstance(raw_src, list) or not all(isinstance(x, dict) for x in raw_src):
        bad.append("tool.poetry.source 不是表格陣列，未檢查")
        raw_src = []
    for src in raw_src:
        ok = public_pypi(src.get("url"))
        sources[str(src.get("name"))] = ok
        if not ok:
            bad.append(f"tool.poetry.source {src.get('name') or '?'}：{str(src.get('url'))[:80]}（不是公開 PyPI）")
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    tables += [(g or {}).get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
    for table in tables:
        for name, spec in table.items():
            if name.lower() == "python":
                continue
            if isinstance(spec, dict) and any(k in spec for k in ("git", "url", "path", "file")):
                bad.append(f"{name}（{', '.join(k for k in ('git', 'url', 'path', 'file') if k in spec)}）")
            elif isinstance(spec, dict) and "source" in spec and not sources.get(str(spec["source"])):
                bad.append(f"{name}（tool.poetry source {str(spec['source'])[:40]} 不是公開 PyPI 或未宣告）")
            else:
                out.append((name, None))
    return out, bad


_PUBLIC_PYPI = {"https://pypi.org/simple", "https://pypi.python.org/simple", "https://pypi.org/pypi"}

PYPI_INDEXES = ("https://pypi.org/simple", "https://pypi.org/simple/", "https://pypi.org/pypi", "https://pypi.org/pypi/")


def _lock_packages(data):
    """uv.lock / poetry.lock 的 [[package]] → ([(名稱, 版本)], [無法以 registry 驗證的條目])。
    略過本地專案（editable / virtual / directory、非封存檔的 path，即專案自己的程式碼）。git、url、本地封存檔、
    私有 registry 來源查公開 PyPI 不代表裝的是那一份 → 回報給呼叫端記 incomplete（同 _npm_lock 的非 registry 條目）。"""
    out, bad = [], []
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        name, src = pkg["name"], pkg.get("source") or {}
        kind = src.get("type")                       # poetry.lock：git／url／file／directory／legacy（私有 index）
        if any(k in src for k in ("editable", "virtual", "directory")) or kind == "directory" \
                or ("path" in src and not ARCHIVE_RE.search(str(src["path"]))):
            continue
        why = None
        if "git" in src or kind == "git":
            why = "git"
        elif kind == "url" or ("url" in src and kind != "legacy"):
            why = "url"
        elif "path" in src or kind == "file":
            why = "本地封存檔"
        elif "registry" in src and str(src["registry"]) not in PYPI_INDEXES:
            why = f"registry {src['registry']}"
        elif kind == "legacy" and str(src.get("url") or "") not in PYPI_INDEXES:
            why = f"私有 index {src.get('url') or src.get('reference') or '?'}"
        if why:
            bad.append(f"{name}（{why}）")
        else:
            out.append((name, pkg.get("version")))
    return out, bad


# ---------------------------------------------------------------- package.json、package-lock.json

DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
NPM_REGISTRIES = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
SEMVER = re.compile(r"^\d+\.\d+\.\d+")


def _npm_lock(path, text):
    """package-lock.json（lockfileVersion 1–3）→ ([(名稱, 版本, 是否直接相依)], [無法以 registry 驗證的條目])。

    v2/v3 讀 packages（鍵為 node_modules/…，名稱取最後一段；別名以 name 欄位為實名）；v1 遞迴讀 dependencies
    （別名寫成 version: npm:<實名>@<版本>）。略過 workspace 連結（link: true，即專案自己的程式碼）。
    resolved 不在 npm registry（git、file、tarball URL、私有 registry）或版本不是 semver 的條目，
    無法以 registry 驗證 → 回報給呼叫端記 incomplete，不當成已檢查。
    直接相依：根目錄與 workspace 宣告的相依（v1 取同目錄的 package.json）；讀不到時全部視為直接相依（從嚴）。
    text：parse_manifest 以 read_text 讀好的內容（讀不到已由呼叫端記入無法驗證）。"""
    try:
        data = json.loads(text)
    except ValueError:
        return [], ["整份檔案無法解析"]
    out, bad = [], []

    def add(key, name, ver, meta, direct):
        resolved = meta.get("resolved")
        if (resolved and not str(resolved).startswith(NPM_REGISTRIES)) or not SEMVER.match(ver):
            bad.append(key)
        else:
            out.append((name, ver, direct))

    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict):
        direct = set()
        for key, meta in pkgs.items():
            if "node_modules/" not in key and isinstance(meta, dict):
                for sec in DEP_SECTIONS:
                    direct |= set(meta.get(sec) or {})
        for key, meta in pkgs.items():
            if "node_modules/" not in key or not isinstance(meta, dict) or meta.get("link"):
                continue
            short = key.rsplit("node_modules/", 1)[1]
            add(key, meta.get("name") or short, str(meta.get("version") or ""), meta,
                key == f"node_modules/{short}" and short in direct)
        return out, bad
    try:
        pj = json.loads(read_text(Path(path).with_name("package.json")))
        direct = set().union(*(set(pj.get(sec) or {}) for sec in DEP_SECTIONS))
    except (ValueError, AttributeError, TypeError):   # TextUnreadable 是 ValueError；區段不是物件 → TypeError。都從嚴視為直接相依
        direct = None

    def walk(deps, prefix):
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            real, ver = name, str(meta.get("version") or "")
            if ver.startswith("npm:"):
                real, _, ver = ver[4:].rpartition("@")
            add(prefix + name, real, ver, meta, direct is None or (not prefix and name in direct))
            walk(meta.get("dependencies"), f"{prefix}{name} > ")
    walk(data.get("dependencies") if isinstance(data, dict) else None, "")
    return out, bad


# 確切版本：1.2.3、=1.2.3、v1.2.3（含 prerelease／build）。^1.2.3、~1.2.3 是範圍，不在此列（#580）：沒有鎖定檔時 npm 裝的是
# 符合範圍的最新版，以前卻拿下限版本做冷卻期與安裝 hook 檢查
NPM_EXACT = re.compile(r'^=?v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$')
NPM_NONREGISTRY = re.compile(r'^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|ssh:|file:|link:|workspace:|\.|/)')


def _npm_spec(name, spec):
    """package.json 的版本規格 → (實名, 鎖定版本或 None, 無法驗證的原因或 None)。
    npm:<實名>@<版本> 別名以實名查（安裝的是實名）；git／URL／本地路徑不是 registry 來源 → 無法驗證；
    tag／範圍（latest、*、^1.2.3、~1.2.3、>=1 <2）→ 版本 None，以 registry 最新版做冷卻期與 hook 檢查。"""
    spec = str(spec).strip()
    if spec.startswith("npm:"):
        real, _, ver = spec[4:].rpartition("@")
        if not real:
            real, ver = ver, ""
        name, spec = real, ver
    if NPM_NONREGISTRY.match(spec) or "/" in spec:
        return name, None, f"{name}: {spec!r} 不是 npm registry 版本（git／URL／本地路徑）"
    m = NPM_EXACT.match(spec)
    return name, (m.group(1) if m else None), None


# overrides／resolutions／bundleDependencies（#312）：這些欄位會改變實際安裝的版本或來源，以前完全不看——
# 在 overrides 把相依換成 git URL 或仿冒名稱，快篩照樣 pass。
NPM_NAME = re.compile(r"^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$", re.I)


def _npm_key_name(key):
    """overrides／resolutions 的鍵 → 套件實名：去掉版本選擇（pkg@^1、@scope/pkg@1）。"""
    at = key.find("@", 1)
    return key[:at] if at > 0 else key


def _resolution_target(selector):
    """yarn resolutions 的選擇器（pkg、a/**/pkg、a/@scope/pkg、**/pkg@1）→ 目標套件實名。"""
    parts = [x for x in selector.split("/") if x]   # a/**/pkg 的 ** 不會是最後一段；只寫 ** 則名稱不合法 → bad
    if len(parts) >= 2 and parts[-2].startswith("@"):
        return _npm_key_name(parts[-2] + "/" + parts[-1])
    return _npm_key_name(parts[-1]) if parts else ""


def _npm_extra(j):
    """package.json 的 overrides（npm，可巢狀；"." 是父層套件本身；"$pkg" 引用根相依）、resolutions（yarn）、
    bundleDependencies／bundledDependencies → ([(實名, 鎖定版本)], [無法驗證的條目])。"""
    out, bad = [], []
    root_deps = {}
    for sec in DEP_SECTIONS:
        if isinstance(j.get(sec), dict):
            root_deps.update(j[sec])

    def spec_of(where, name, spec):
        if spec.startswith("$"):
            if spec[1:] in root_deps:
                return   # 引用已宣告的根相依：那一筆已經檢查過
        real, ver, why = _npm_spec(name, spec)
        if why:
            bad.append(f"{where}.{why}")
        else:
            out.append((real, ver))

    def walk(node, parent, where):
        if not isinstance(node, dict):
            bad.append(f"{where} 不是物件，未檢查"); return
        for key, val in node.items():
            name = parent if key == "." else _npm_key_name(key)
            if key == "." and parent is None:
                bad.append(f"{where}.\".\" 沒有父層套件，未檢查"); continue
            if not NPM_NAME.match(name or ""):
                bad.append(f"{where}.{str(key)[:60]} 不是合法的套件名稱，未檢查"); continue
            if isinstance(val, str):
                spec_of(where, name, val)
            elif isinstance(val, dict):
                walk(val, name, f"{where}.{key}")
            else:
                bad.append(f"{where}.{key} 不是字串或物件，未檢查")

    if "overrides" in j:
        walk(j["overrides"], None, "overrides")
    if "resolutions" in j:
        res = j["resolutions"]
        if not isinstance(res, dict):
            bad.append("resolutions 不是物件，未檢查")
        else:
            for sel, val in res.items():
                name = _resolution_target(str(sel))
                if not isinstance(val, str) or not NPM_NAME.match(name):
                    bad.append(f"resolutions.{str(sel)[:60]} 無法解析，未檢查"); continue
                spec_of("resolutions", name, val)
    for key in ("bundleDependencies", "bundledDependencies"):
        if key not in j or isinstance(j[key], bool):
            continue   # true：打包 dependencies 裡已宣告（已檢查）的套件
        val = j[key]
        if not isinstance(val, list) or not all(isinstance(x, str) and NPM_NAME.match(x) for x in val):
            bad.append(f"{key} 不是布林值或合法套件名稱的陣列，未檢查"); continue
        out += [(x, None) for x in val]
    return out, bad


# ---------------------------------------------------------------- pnpm-lock.yaml、yarn.lock

def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _split_yaml_kv(line: str) -> tuple[str, str]:
    """切分 YAML 的 `key: value`（處理帶引號的鍵，如 `'@scope/pkg@1.0.0':`）。"""
    s = line.strip()
    if s and s[0] in ("'", '"'):
        q = s[0]
        end = s.find(q, 1)
        if end > 0 and end + 1 < len(s) and s[end + 1] == ":":
            return s[1:end], s[end + 2:].strip()
    k, sep, v = s.partition(":")
    return (_unquote(k), v.strip()) if sep else ("", "")


_PNPM_NONREG_VER = re.compile(r"^(file:|https?:|git\+|github:|gitlab:|bitbucket:|ssh:|patch:)")
_PNPM_LOCAL_VER = re.compile(r"^(link:|workspace:)")


def _pnpm_pkg_key(raw_key: str) -> tuple[str, str] | None:
    """pnpm-lock.yaml `packages:` 的鍵 → (套件名, 版本)；支援 v9（pkg@1.2.3、@s/p@1.2.3(peer)）、
    v6（/pkg@1.2.3）與 v5（/pkg/1.2.3、/@s/p/1.2.3）。無法辨識或非 registry 鍵回 None。"""
    key = _unquote(raw_key).lstrip("/")
    if not key or _PNPM_NONREG_VER.match(key) or _PNPM_LOCAL_VER.match(key):
        return None
    # 去掉 peer 相依後綴（v6/v9 的 `(...)` 或 v5 的 `_peer@...`）
    key = key.split("(", 1)[0]
    if "_" in key and "@" in key.split("_", 1)[1]:
        key = key.split("_", 1)[0]
    name, sep, ver = key.rpartition("@")
    if sep and name and (not key.startswith("@") or "/" in name):
        if NPM_NAME.match(name) and SEMVER.match(ver):
            return name, ver
    # v5 斜線分隔：pkg/1.2.3 或 @scope/pkg/1.2.3
    name, sep, ver = key.rpartition("/")
    if sep and name and NPM_NAME.match(name) and SEMVER.match(ver):
        return name, ver
    return None


def _pnpm_lock(path, text: str):
    """pnpm-lock.yaml（v5 / v6 / v9，純 stdlib）→ ([(名稱, 版本, 是否直接相依)], [無法驗證的條目])。
    缺少 lockfileVersion → 整份無法解析；resolution 含非 npm registry tarball／git／directory → 記入 bad。"""
    lines = text.splitlines()
    has_version = False
    section = None
    sub_sec = None
    imp_dep_sec = None
    direct: set[str] = set()
    saw_direct_section = False
    pkg_blocks: list[tuple[str, list[str]]] = []
    cur_pkg: tuple[str, list[str]] | None = None
    out, bad = [], []

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            if cur_pkg is not None:
                pkg_blocks.append(cur_pkg)
                cur_pkg = None
            k, v = _split_yaml_kv(raw)
            section, sub_sec, imp_dep_sec = k, None, None
            if k == "lockfileVersion" and _unquote(v):
                has_version = True
            elif k in DEP_SECTIONS:
                saw_direct_section = True
            continue
        if section == "importers":
            if indent == 2:
                sub_sec, imp_dep_sec = _split_yaml_kv(raw)[0], None
            elif indent == 4 and sub_sec is not None:
                k, _ = _split_yaml_kv(raw)
                imp_dep_sec = k if k in DEP_SECTIONS else None
                if imp_dep_sec:
                    saw_direct_section = True
            elif indent == 6 and imp_dep_sec:
                k, v = _split_yaml_kv(raw)
                if k:
                    direct.add(k)
                    vv = _unquote(v)
                    if vv and _PNPM_NONREG_VER.match(vv):
                        bad.append(f"importers.{sub_sec}.{k}: {vv[:60]}")
            elif indent == 8 and imp_dep_sec:
                k, v = _split_yaml_kv(raw)
                vv = _unquote(v)
                if k == "version" and vv and _PNPM_NONREG_VER.match(vv):
                    bad.append(f"importers.{sub_sec}: {vv[:60]}")
        elif section in DEP_SECTIONS and indent == 2:
            k, v = _split_yaml_kv(raw)
            if k:
                direct.add(k)
                vv = _unquote(v)
                if vv and _PNPM_NONREG_VER.match(vv):
                    bad.append(f"{section}.{k}: {vv[:60]}")
        elif section == "packages":
            if indent == 2:
                if cur_pkg is not None:
                    pkg_blocks.append(cur_pkg)
                k, _ = _split_yaml_kv(raw)
                cur_pkg = (k, [])
            elif indent >= 4 and cur_pkg is not None:
                cur_pkg[1].append(raw)
    if cur_pkg is not None:
        pkg_blocks.append(cur_pkg)
    if not has_version:
        return [], ["整份檔案無法解析（缺少 lockfileVersion）"]

    for raw_key, body in pkg_blocks:
        # 檢查 resolution 是否指向非 npm registry（支援多行與行內 `{tarball: ..., type: git, repo: ...}`）
        nonreg = None
        kvs: list[tuple[str, str]] = []
        for b in body:
            bk, bv = _split_yaml_kv(b)
            if bk == "resolution" and bv.startswith("{") and bv.endswith("}"):
                for item in bv[1:-1].split(","):
                    ik, iv = _split_yaml_kv(item)
                    if ik:
                        kvs.append((ik, _unquote(iv)))
            elif bk:
                kvs.append((bk, _unquote(bv)))
        for bk, bv_u in kvs:
            if bk == "tarball" and bv_u and not bv_u.startswith(NPM_REGISTRIES):
                nonreg = f"{raw_key}（tarball 非公開 npm registry）"; break
            if bk == "type" and bv_u in ("git", "directory"):
                nonreg = f"{raw_key}（resolution.type={bv_u}）"; break
            if bk == "repo" and bv_u:
                nonreg = f"{raw_key}（git repo）"; break
        if nonreg:
            bad.append(nonreg)
            continue
        parsed = _pnpm_pkg_key(raw_key)
        if parsed is None:
            if not _PNPM_LOCAL_VER.match(_unquote(raw_key).lstrip("/")):
                bad.append(raw_key)
            continue
        name, ver = parsed
        is_direct = (name in direct) if saw_direct_section else None
        out.append((name, ver, is_direct))
    return out, bad


def _yarn_descriptor_name_spec(header: str) -> tuple[str, str] | None:
    """Yarn Classic v1 區塊標頭（如 `"@scope/pkg@^1.0.0", "@scope/pkg@~1.0.2":`）→ (實名, 版本規格)。"""
    h = header.rstrip(":").strip()
    # 取第一個逗號前的 descriptor（忽略引號內逗號）
    in_q = None
    first = h
    for i, ch in enumerate(h):
        if ch in ('"', "'"):
            in_q = None if in_q == ch else (ch if in_q is None else in_q)
        elif ch == "," and in_q is None:
            first = h[:i]
            break
    desc = _unquote(first)
    if not desc:
        return None
    if "@npm:" in desc:
        _, _, rest = desc.partition("@npm:")
        real, rsep, rspec = rest.rpartition("@")
        if rsep and real and (not rest.startswith("@") or "/" in real):
            return real, rspec
        return rest, ""
    name, sep, spec = desc.rpartition("@")
    if not sep or not name:
        return None
    return name, spec


_YARN_BERRY_NPM = re.compile(r"^(.+)@npm:(.+)$")


def _yarn_lock(path, text: str):
    """yarn.lock（Classic v1 與 Berry v2+，純 stdlib）→ ([(名稱, 版本, 是否直接相依)], [無法驗證的條目])。
    略過 Berry `@workspace:` 本專案條目；非 npm registry 來源（git、file、https tarball、patch、portal）記入 bad。"""
    try:
        pj = json.loads(read_text(Path(path).with_name("package.json")))
        direct = set().union(*(set(pj.get(sec) or {}) for sec in DEP_SECTIONS))
    except (ValueError, AttributeError, TypeError):
        direct = None

    blocks: list[tuple[str, list[str]]] = []
    cur: tuple[str, list[str]] | None = None
    has_v1_header = False
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("#"):
            if "yarn lockfile v1" in s.lower():
                has_v1_header = True
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            if cur is not None:
                blocks.append(cur)
                cur = None
            if s.endswith(":"):
                cur = (s, [])
            else:
                return [], ["整份檔案無法解析"]
        elif cur is not None:
            cur[1].append(raw)
        else:
            return [], ["整份檔案無法解析"]
    if cur is not None:
        blocks.append(cur)
    if not blocks and not has_v1_header:
        return [], ["整份檔案無法解析"]

    out, bad = [], []
    for header, body in blocks:
        if header.rstrip(":").strip() == "__metadata":
            continue
        ver, resolved, resolution = "", "", ""
        for b in body:
            if len(b) - len(b.lstrip(" ")) != 2:
                continue
            bs = b.strip()
            # Berry: `key: value`；Classic v1: `key "value"` 或 `key value`
            if ":" in bs and (bs.split(":", 1)[0].strip() in ("version", "resolution", "resolved")):
                k, _, v = bs.partition(":")
            else:
                parts = bs.split(None, 1)
                k, v = (parts[0], parts[1]) if len(parts) == 2 else ("", "")
            val = _unquote(v)
            if k == "version":
                ver = val
            elif k == "resolved":
                resolved = val
            elif k == "resolution":
                resolution = val
        if resolution:
            if "@workspace:" in resolution:
                continue
            m = _YARN_BERRY_NPM.match(resolution)
            if not m:
                bad.append(f"{header.rstrip(':')}（非 npm registry：{resolution[:60]}）")
                continue
            name, rver = m.group(1), m.group(2)
            final_ver = ver or rver
            if not NPM_NAME.match(name) or not SEMVER.match(final_ver):
                bad.append(header.rstrip(":"))
                continue
            out.append((name, final_ver, True if direct is None else (name in direct)))
        else:
            parsed = _yarn_descriptor_name_spec(header)
            if parsed is None:
                bad.append(header.rstrip(":"))
                continue
            name, spec = parsed
            if (resolved and not resolved.startswith(NPM_REGISTRIES)) \
                    or NPM_NONREGISTRY.match(spec) \
                    or not NPM_NAME.match(name) or not SEMVER.match(ver):
                bad.append(header.rstrip(":"))
                continue
            out.append((name, ver, True if direct is None else (name in direct)))
    return out, bad


# ---------------------------------------------------------------- 入口

def _merge_direct(a, b):
    """同一個套件出現多次時合併直接／間接：任何一次是直接 → 直接；否則只要有一次無法確定 → 無法確定（視同直接）；
    只有每一次都確定是間接才算間接。"""
    if a is True or b is True:
        return True
    if a is None or b is None:
        return None
    return False


def _merge_hashes(a: tuple[str, ...], b: tuple[str, ...]) -> tuple[str, ...]:
    """同一套件出現多次時保守合併雜湊：任一次未釘選雜湊 → ()（可能安裝 sdist）；皆釘選則取聯集（每個雜湊都須為 wheel）。"""
    if not a or not b:
        return ()
    return tuple(dict.fromkeys(a + b))


def parse_manifest(paths, *, root) -> Parsed:
    """清單檔 → Parsed。root：-r 引入的包含邊界（目標專案根目錄）。檔案在 root 之下時邊界是 root；
    不在 root 之下（例如單獨傳入樹外的檔案）時退回該檔所在目錄。

    無法解析的檔、非 registry 來源的條目、沒有對應解析器的檔都回報，不靜默略過（incomplete ≠ pass，第四次審視 S-1／S-2）。
    不存在的檔案略過（指定的檔案不存在由呼叫端另外處理）。"""
    root = Path(root).resolve()
    out, bad, unparsed = [], [], []
    for p in paths:
        p = Path(p)
        try:
            p.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:   # 上層目錄沒有權限等：不能當成不存在（#311）
            bad.append(f"{p.name}: 無法確認檔案（{type(e).__name__}），其中的套件未檢查"); continue
        if UNPARSED_RE.search(p.name):
            unparsed.append(str(p))
            continue
        try:   # 損壞的 symlink、同名目錄、無法解碼、含 NUL → 未完成（#311；以前 errors="ignore" 或拋出未捕捉的 OSError）
            text = read_text(p)
        except TextUnreadable as e:
            bad.append(f"{p.name}: {e}，其中的套件未檢查"); continue
        if p.name in ("package-lock.json", "npm-shrinkwrap.json"):
            e, b = _npm_lock(p, text)
            out += [("npm", n, v, d) for n, v, d in e]
            bad += [f"{p.name}: {x}" for x in b]
        elif p.name == "pnpm-lock.yaml":
            e, b = _pnpm_lock(p, text)
            out += [("npm", n, v, d) for n, v, d in e]
            bad += [f"{p.name}: {x}" for x in b]
        elif p.name == "yarn.lock":
            e, b = _yarn_lock(p, text)
            out += [("npm", n, v, d) for n, v, d in e]
            bad += [f"{p.name}: {x}" for x in b]
        elif p.name == "package.json" or p.name.endswith(".json") and "package" in p.name:
            try:
                j = json.loads(text)
            except ValueError as e:
                bad.append(f"{p.name}: JSON 無法解析（{type(e).__name__}）"); continue
            if not isinstance(j, dict):
                bad.append(f"{p.name}: 不是 JSON 物件"); continue
            for sec in DEP_SECTIONS:
                deps = j.get(sec) or {}
                if not isinstance(deps, dict):
                    bad.append(f"{p.name}: {sec} 不是物件"); continue
                for name, spec in deps.items():
                    real, ver, why = _npm_spec(name, spec)
                    if why:
                        bad.append(f"{p.name} {sec}.{why}")
                    else:
                        out.append(("npm", real, ver, True))
            e, b = _npm_extra(j)   # overrides、resolutions、bundleDependencies（#312）
            out += [("npm", n, v, True) for n, v in e]
            bad += [f"{p.name} {x}" for x in b]
        elif p.name == "pyproject.toml":
            data = _toml(text)
            if data is None:
                bad.append(f"{p.name}: TOML 無法解析（或 tomllib 缺席）"); continue
            e, b = _pyproject_deps(data)
            out += [("pypi", n, v, True) for n, v in e]
            bad += [f"{p.name}: {x}" for x in b]
        elif p.name in ("uv.lock", "poetry.lock"):
            data = _toml(text)
            if data is None:
                bad.append(f"{p.name}: TOML 無法解析（或 tomllib 缺席）"); continue
            e, b = _lock_packages(data)
            out += [("pypi", n, v, None) for n, v in e]
            bad += [f"{p.name}: {x}" for x in b]
        elif REQUIREMENTS_RE.search(p.as_posix()):
            e, b = _requirements(p, root if root in p.resolve().parents else p.resolve().parent)
            out += [("pypi", n, v, None, h) for n, v, h in e]
            bad += b
        else:
            # 被當成 manifest 卻沒有對應的解析器：套件一個都沒查，不能當成「沒有相依」（incomplete ≠ pass）
            bad.append(f"{p.name}: 沒有對應的解析器，其中的套件未檢查")
    # 去重
    seen, uniq = {}, []
    for row in out:
        eco, n, v, d = row[:4]
        h = row[4] if len(row) > 4 else ()
        k = (eco, n.lower(), v)
        if k in seen:
            i = seen[k]
            uniq[i] = Dep(eco, uniq[i].name, v, _merge_direct(uniq[i].direct, d), _merge_hashes(uniq[i].hashes, h))
        else:
            seen[k] = len(uniq)
            uniq.append(Dep(eco, n, v, d, h))
    return Parsed(tuple(uniq), tuple(dict.fromkeys(bad)), tuple(unparsed))   # 鑽石型 -r 會讓同一筆原因出現兩次
