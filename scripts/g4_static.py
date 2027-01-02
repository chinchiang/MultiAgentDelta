#!/usr/bin/env python3
"""VibeSec G4 靜態檢查：隱形 Unicode（Rules File Backdoor）、Supabase RLS、Agent 工具 allow-list、HITL、
單層 middleware 授權、MCP resource indicator。

  python3 -I scripts/g4_static.py --target <受測專案> --out <輸出目錄> [--commit <sha>]
  python3 scripts/g4_static.py selftest

輸出：<out>/g4-static.sarif、<out>/g4-gate.json（VS-G4-LLM-REVIEW 為 pending，由 scripts/g4_review.py 接續判定）。
退出碼：受信任政策的 mode 是 enforce 且有 blocking 發現 → 1；其餘 0；參數不合法 → 2（argparse）。
mode 一律取自受信任政策（vibesec_policy.load_policy，ADR 0002）；沒有 --mode 參數（#203 移除）。
"""
from __future__ import annotations
import argparse, json, os, pathlib, re, subprocess, sys, tempfile, unicodedata

ROOT = pathlib.Path(__file__).resolve().parent.parent
DANGEROUS_TOOLS_REL = "config/policy/dangerous-tools.json"


def load_dangerous_tools(policy_root: pathlib.Path = ROOT) -> tuple[re.Pattern | None, str | None]:
    """從受信任樹讀取高危工具名稱樣式（純 stdlib json，#346）。
    檔案缺席、無法解析、結構不合法或正則語法錯誤 → (None, 原因)，呼叫端將 VS-G4-AGENT-TOOL-ALLOWLIST 記 untested。"""
    p = pathlib.Path(policy_root) / DANGEROUS_TOOLS_REL
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, f"{DANGEROUS_TOOLS_REL} 無法讀取或解析（{type(e).__name__}）"
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("categories"), dict) or not doc["categories"]:
        return None, f"{DANGEROUS_TOOLS_REL} 結構不合法（須含 version: 1 與非空 categories）"
    patterns: list[str] = []
    for cat, items in doc["categories"].items():
        if not isinstance(items, list) or not items or not all(isinstance(x, str) and x.strip() for x in items):
            return None, f"{DANGEROUS_TOOLS_REL} 的 categories.{cat} 必須是非空字串清單"
        patterns.extend(x.strip() for x in items)
    try:
        return re.compile("(" + "|".join(patterns) + ")", re.I), None
    except re.error as e:
        return None, f"{DANGEROUS_TOOLS_REL} 含無效正規表示式（{e}）"


TOOL_NAME, TOOL_VERSION = "vibesec-g4-static", "1.0.0"
# LLM 審查控制：由 g4_review.py 依審查紀錄判定（GateRun 的 deferred）。本檔不依賴 PyYAML，是這個 ID 的唯一來源，
# g4_review、g4_access 都從這裡取用
LLM_CONTROL = "VS-G4-LLM-REVIEW"
# G4 gate JSON 的控制（順序同 coverage）；政策檔讀不到時靜態控制記 untested、LLM_CONTROL 維持 pending
CONTROLS = ("VS-G4-RULES-FILE-UNICODE", "ASVS5-V8.2", "ASVS5-V8.3", "VS-G4-AGENT-TOOL-ALLOWLIST", "ASVS5-V2.3",
            "VS-G4-MCP-RESOURCE-INDICATOR", LLM_CONTROL)

# 隱形 Unicode（Rules File Backdoor）：零寬、WJ、BOM、soft hyphen、bidi 控制、bidi isolate、隱形運算子、Tag 字元（可藏 ASCII 指令）
ZWNJ, ZWJ, BOM, VS16 = "\u200c", "\u200d", "\ufeff", "\ufe0f"
INVISIBLE = frozenset(["\u200b", ZWNJ, ZWJ, "\u2060", BOM, "\u00ad"]
                      + [chr(c) for c in range(0x202A, 0x202F)]      # U+202A–U+202E bidi
                      + [chr(c) for c in range(0x2066, 0x206A)]      # U+2066–U+2069 isolates
                      + [chr(c) for c in range(0x2061, 0x2065)]      # U+2061–U+2064 invisible operators
                      + [chr(c) for c in range(0xE0000, 0xE0080)]    # Unicode Tag 字元
                      + ["\u180e", "\u3164", "\u115f", "\u1160", "\uffa0"])   # 看似空白的填充字元（#470）：蒙古文母音分隔符、韓文填充字
# 有合法用途、只在可疑脈絡回報的字元（#470）：
#   bidi 標記 LRM、RLM、ALM：同一行有由右至左的文字（希伯來文、阿拉伯文等）時是正常排版，否則回報；
#   變體選擇符（U+FE00–FE0F、U+E0100–E01EF）：緊接在一個看得見的字之後、單獨一個（emoji 的 VS16、漢字異體 IVS）是正常用法；
#   連續兩個以上（可用來夾帶資料）、在行首、或接在空白與其他隱形字元之後 → 回報。
BIDI_MARKS = frozenset(["\u200e", "\u200f", "\u061c"])
_RTL = ((0x0590, 0x05FF), (0x0700, 0x07BF), (0xFB1D, 0xFB4F)) + ((0x0600, 0x06FF), (0x0750, 0x077F), (0x08A0, 0x08FF),
                                                                 (0xFB50, 0xFDFF), (0xFE70, 0xFEFC))   # 希伯來、敘利亞、它拿＋阿拉伯
# 合法用法只認三種（#588），其餘照舊回報：
#   檔首的 BOM（整個檔案的第一個字元）；
#   emoji 序列內的 ZWJ：前一個字元（略過一個 VS16）與後一個字元都是 emoji（U+1F469 U+200D U+1F4BB、U+1F3F3 U+FE0F U+200D U+1F308 這類序列）；
#   單字內的連接控制字元：前後都是阿拉伯文字（波斯文、烏爾都文的 ZWNJ），或都是印度系文字（ZWNJ、ZWJ 都用來控制連字）。
# 前後字元都必須是看得見的字：連續的零寬字元、夾在 ASCII 或中文之間、只有一側是 emoji 的，都不是合法用法。
_EMOJI = ((0x1F000, 0x1FAFF), (0x2600, 0x27BF), (0x2B00, 0x2BFF), (0x2300, 0x23FF))
_ARABIC = ((0x0600, 0x06FF), (0x0750, 0x077F), (0x08A0, 0x08FF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFC))
_INDIC = ((0x0900, 0x0DFF),)   # 天城文、孟加拉文、古木基文、古吉拉特文、奧里亞文、坦米爾文、泰盧固文、康納達文、馬拉雅拉姆文、僧伽羅文


def _in(ch: str, ranges) -> bool:
    return len(ch) == 1 and any(lo <= ord(ch) <= hi for lo, hi in ranges)


def _letter(ch: str, ranges) -> bool:
    """ch 是 ranges 內看得見的字（字母或附加符號）：區段內的格式控制字元（U+061C ALM）與未指派碼位不算。"""
    return _in(ch, ranges) and unicodedata.category(ch)[0] in "LM"


def _legit_joiner(text: str, i: int) -> bool:
    """text[i] 是 ZWJ 或 ZWNJ：是不是 emoji 序列或阿拉伯文、印度系文字單字內的合法用法。"""
    prev, nxt = text[i - 1:i], text[i + 1:i + 2]
    if text[i] == ZWJ:
        base = text[i - 2:i - 1] if prev == VS16 else prev
        if _in(base, _EMOJI) and _in(nxt, _EMOJI):
            return True
        return _letter(prev, _INDIC) and _letter(nxt, _INDIC)
    return (_letter(prev, _ARABIC) and _letter(nxt, _ARABIC)) or (_letter(prev, _INDIC) and _letter(nxt, _INDIC))


def _is_vs(ch: str) -> bool:
    return len(ch) == 1 and (0xFE00 <= ord(ch) <= 0xFE0F or 0xE0100 <= ord(ch) <= 0xE01EF)


def _legit_vs(line: str, k: int) -> bool:
    """line[k] 是變體選擇符：緊接在看得見的字之後（不是空白、其他變體選擇符或 bidi 標記）。
    連續兩個以上時第二個起的前一個字是變體選擇符 → 照報；前一個是其他隱形字元時那個字元本身就會報。"""
    prev = line[k - 1:k]
    return bool(prev) and not prev.isspace() and not _is_vs(prev) and prev not in BIDI_MARKS


def invisible_hits(text: str) -> list[tuple[int, list[str]]]:
    """[(行號, [碼位…])]：text 中不屬於合法用法的隱形 Unicode。"""
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        rtl = None   # 這一行有沒有由右至左的文字：只在遇到 bidi 標記時才算
        hits = []
        for k, ch in enumerate(line):
            if ch in INVISIBLE:
                if (n == 1 and k == 0 and ch == BOM) or (ch in (ZWJ, ZWNJ) and _legit_joiner(line, k)):
                    continue
            elif ch in BIDI_MARKS:
                if rtl is None:
                    rtl = any(_letter(c, _RTL) for c in line)
                if rtl:
                    continue
            elif not (_is_vs(ch) and not _legit_vs(line, k)):
                continue
            hits.append(hex(ord(ch)))
        if hits: out.append((n, hits))
    return out


_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)?\$")
# 字串邊界有歧義的寫法：反斜線跳脫的引號（E'\''；standard_conforming_strings 關閉時一般字串也是）與 dollar-quoting。
# sql_code 的切法和資料庫只要有一處不同，就能把敘述藏進「註解」或「字串」；有這些寫法的檔案，
# 「停用 RLS」與「建表」照原文判定（變嚴，註解掉的敘述也報），只有「enable 算不算數」看去註解後的內容。
SQL_AMBIGUOUS = re.compile(r"\\|\$[^\s$]*\$")


# 表名（#471）：識別字可加雙引號（大小寫照原樣）或不加（Postgres 轉成小寫），可帶 schema；沒寫 schema 是 public。
# 以前只抓 ["`]?[A-Za-z0-9_.]+：create table "public"."notes" 的表名被抓成 public，也和 alter table notes 對不上。
_SQL_IDENT = r'(?:"(?:[^"]|"")+"|`[^`]+`|[A-Za-z_][\w$]*)'
SQL_QNAME = rf'{_SQL_IDENT}(?:\s*\.\s*{_SQL_IDENT})?'
SQL_CREATE = re.compile(rf'\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?({SQL_QNAME})', re.I)
SQL_ENABLE = re.compile(rf'\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({SQL_QNAME})\s+enable\s+row\s+level\s+security', re.I)
SQL_DROP = re.compile(rf'\bdrop\s+table\s+(?:if\s+exists\s+)?({SQL_QNAME}(?:\s*,\s*{SQL_QNAME})*)', re.I)


def sql_table_key(qname: str) -> tuple[str, str]:
    """表名 → (schema, 表)：去掉引號（"" 還原成 "），沒加引號的轉小寫，沒寫 schema 補 public。"""
    parts = [m.group(0) for m in re.finditer(_SQL_IDENT, qname)]
    norm = [x[1:-1].replace('""', '"') if x[0] == '"' else x[1:-1] if x[0] == "`" else x.lower() for x in parts]
    return (norm[0], norm[1]) if len(norm) == 2 else ("public", norm[0])


def sql_table_label(key: tuple[str, str]) -> str:
    """(schema, 表) → 顯示名稱：只有需要時才加引號（public.notes、"App"."Notes"）。"""
    return ".".join(x if re.fullmatch(r"[a-z_][a-z0-9_$]*", x) else '"' + x.replace('"', '""') + '"' for x in key)


def sql_code(body: str) -> str:
    """SQL 去掉註解（-- 到行尾、可巢狀的 /* */）後的內容；註解換成空白，換行保留。字串常值與帶引號識別字裡的 --、/* 不是註解。
    dollar-quoted 字串（$$…$$、$tag$…$tag$）整段保留：裡面的 --、/* 不是註解。
    RLS 的判斷只看敘述（#588）：註解裡的 enable row level security 不算已啟用。"""
    out, i, n = [], 0, len(body)
    while i < n:
        ch = body[i]
        # 識別字後面的 $ 是識別字的一部分（a$$ 是合法名稱），不是 dollar-quoting 的開頭
        tag = _DOLLAR_TAG.match(body, i) if ch == "$" and not (body[i - 1:i].isalnum() or body[i - 1:i] in ("_", "$")) else None
        if tag:
            j = body.find(tag.group(0), tag.end())
            j = n if j < 0 else j + len(tag.group(0))
            out.append(body[i:j]); i = j
        elif ch in "'\"":
            j = i + 1
            while j < n:
                if body[j] == ch:
                    if body[j + 1:j + 2] == ch: j += 2; continue   # '' 是字串裡的單引號
                    break
                j += 1
            out.append(body[i:j + 1]); i = j + 1
        elif body.startswith("--", i):
            j = body.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j
        elif body.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if body.startswith("/*", j): depth, j = depth + 1, j + 2
                elif body.startswith("*/", j): depth, j = depth - 1, j + 2
                else: j += 1
            out.append("".join(c if c == "\n" else " " for c in body[i:j])); i = j
        else:
            out.append(ch); i += 1
    return "".join(out)


# ------------------------------------------------------------------ single-middleware-authz 的應用範圍（#313）
def is_test_file(p: str) -> bool:
    """測試檔：tests/ 目錄下、test_*.py、*_test.py。測試的 Depends 不是生產服務的路由層授權。"""
    parts = p.split("/")
    name = parts[-1]
    return "tests" in parts[:-1] or name.startswith("test_") or name.endswith("_test.py")


def _module_files(base: str, dotted: str) -> list[str]:
    """base 目錄下 dotted 模組可能對應的檔案（a.b → a/b.py、a/b/__init__.py）。"""
    rel = "/".join(x for x in [base, *dotted.split(".")] if x and x != ".")
    return [rel + ".py", rel + "/__init__.py"] if rel else ["__init__.py"]


def _imported_files(p: str, tree) -> set[str]:
    """p 以 import／from … import 明確匯入、存在於受驗樹（目前目錄）的 Python 檔。
    絕對匯入依序以 p 所在目錄的每一層上層（含根目錄）為套件根解析：backend/app/main.py 的 from app.deps import x
    對到 backend/app/deps.py。相對匯入（from .deps、from . import deps）以 p 的套件解析。"""
    import ast
    here = p.rsplit("/", 1)[0] if "/" in p else ""
    parts = here.split("/") if here else []
    roots = ["/".join(parts[:k]) for k in range(len(parts), -1, -1)]
    cands: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                cands += [f for r in roots for f in _module_files(r, a.name)]
        elif isinstance(node, ast.ImportFrom):
            if node.level:   # 相對匯入：level 1 = p 所在的套件
                up = parts[:len(parts) - (node.level - 1)] if node.level - 1 <= len(parts) else None
                if up is None: continue
                bases = ["/".join(up)]
            else:
                bases = roots
            for b in bases:
                mod = node.module or ""
                cands += _module_files(b, mod) if mod else []
                cands += [f for a in node.names for f in _module_files(b, f"{mod}.{a.name}" if mod else a.name)]
    return {c for c in cands if c != p and os.path.isfile(c)}


def in_app_scope(mw_file: str, other: str, imported: set[str]) -> bool:
    """other 是否屬於 mw_file 所在的 FastAPI 應用：同目錄子樹，或是 mw_file 明確匯入的模組。
    測試檔在收集路由層授權時就已排除（route_auth_files），這裡不重複判斷。"""
    here = mw_file.rsplit("/", 1)[0] if "/" in mw_file else ""
    return not here or other.startswith(here + "/") or other in imported


# ------------------------------------------------------------------ Next.js single-middleware：看 route 層（#514）
JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
# route handler 自行驗授權＝呼叫 session／auth 驗證，且有拒絕（401／403）的回應；兩者缺一 → 不算
NEXT_AUTH_CALL = re.compile(r"\b(?:auth|getServerSession|getSession|getServerAuthSession|currentUser|getUser|getToken"
                            r"|requireAuth\w*|requireUser|requireSession|verify\w*|validateSession|checkAuth\w*|withAuth)\s*\(")
NEXT_DENY = re.compile(r"\b40[13]\b|unauthori[sz]ed|forbidden", re.I)


def next_route_url(rel: str) -> str | None:
    """Next.js route handler 相對於應用根目錄（middleware.ts 所在目錄）的路徑 → URL 路徑；不是 handler → None。
    app/**/route.<ext>：去掉 route group (x) 與平行路由 @slot；pages/api/**：去掉副檔名與 index。
    動態區段 [id]、[...slug] 原樣保留（不含 /，matcher 照一段比對）。呼叫端只傳 JS／TS 檔。"""
    parts = rel.split("/")
    stem = parts[-1].rsplit(".", 1)[0]
    if parts[0] == "app" and stem == "route":
        segs = parts[1:-1]
    elif parts[:2] == ["pages", "api"]:
        segs = parts[1:-1] + ([] if stem == "index" else [stem])
    else:
        return None
    segs = [x for x in segs if not (x.startswith("(") and x.endswith(")")) and not x.startswith("@")]
    return "/" + "/".join(segs)


def next_matchers(code: str) -> list | None:
    """middleware.ts（已去掉註解）的 config.matcher → 編譯好的 URL 正規表示式清單；沒有 matcher 或無法判定 → None（涵蓋所有路徑）。
    只認字串與字串陣列，以及 path-to-regexp 的 /:name、/:name*、/:name+；其餘（正規表示式、物件寫法、變數）→ 無法判定。"""
    m = re.search(r"\bmatcher\s*:\s*(\[[^\]]*\]|'[^'\n]*'|\"[^\"\n]*\")", code)
    if not m:
        return None
    body = m.group(1)
    pats = re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"", body)
    pats = [a or b for a, b in pats]
    rest = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "", body)
    if not pats or re.sub(r"[\s,\[\]]", "", rest):
        return None
    out = []
    for pat in pats:
        rx = ""
        for seg in re.split(r"(/:\w+[*+]?)", pat):
            if seg.startswith("/:"):
                rx += "(?:/.*)?" if seg.endswith("*") else "/.+" if seg.endswith("+") else "/[^/]+"
            elif re.search(r"[()?*{}+\\]", seg):
                return None
            else:
                rx += re.escape(seg)
        out.append(re.compile(rx + "/?"))
    return out


def next_handler_authorized(code: str) -> bool:
    """route handler（已去掉註解）是否自行驗授權：呼叫 session／auth 驗證，且有 401／403 的拒絕回應。"""
    return bool(NEXT_AUTH_CALL.search(code) and NEXT_DENY.search(code))


# ------------------------------------------------------------------ Express single-middleware（#472）
NEXT_MW_NAMES = ("middleware.ts", "middleware.js", "middleware.mjs")
# .js／.mjs 的 middleware 要有 Next.js 訊號才算（Express 專案常有 middleware.js 放 helper）；.ts 維持 #514 的判定
NEXT_MW_SIGNAL = re.compile(r"""\bfrom\s+['"]next/server['"]|\brequire\s*\(\s*['"]next/server['"]|\bexport\s+(?:async\s+)?function\s+middleware\b|"""
                            r"""\bexport\s+(?:const|let)\s+middleware\b|\bexport\s*\{[^}]*\bmiddleware\b""")
# Next.js 16 把 middleware 改名為 proxy（proxy.ts／proxy.js，export 名為 proxy 或 default，#636）。proxy.* 是常見檔名
# （http-proxy、開發伺服器的 proxy 設定），所以不論副檔名都要 Next.js 訊號，且要和 app／pages 目錄同一層（官方規定的位置）。
NEXT_PROXY_NAMES = ("proxy.ts", "proxy.js")
NEXT_PROXY_SIGNAL = re.compile(r"""\bfrom\s+['"]next/server['"]|\brequire\s*\(\s*['"]next/server['"]|"""
                               r"""\bexport\s+(?:default\s+)?(?:async\s+)?function\s+proxy\b|\bexport\s+(?:const|let)\s+proxy\b|"""
                               r"""\bexport\s*\{[^}]*\bproxy\b""")
EXPRESS_IMPORT = re.compile(r"""\brequire\s*\(\s*['"]express['"]\s*\)|\bfrom\s+['"]express['"]|\bimport\s+['"]express['"]""")
EXPRESS_RECV = re.compile(r"""\b([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\(\s*\)|(?:express\s*\.\s*)?Router\s*\("""
                          r"""|require\s*\(\s*['"]express['"]\s*\)\s*\.\s*Router\s*\()""")
EXPRESS_VERBS = ("use", "get", "post", "put", "patch", "delete", "all")
# 授權 middleware 的名稱（use() 或路由註冊的 middleware 參數中，字串以外的識別字；多段名稱看最後一段，不分大小寫）。
# 掛載路由（authRouter、authRoutes、authController）與 author 開頭的名稱不算；require('./routes') 的 require 也不算。
_AUTH_TOKEN = re.compile(r"auth|jwt|^require(?:user|login|session|role|admin|permission|scope)|^ensure(?:loggedin|login|user)"
                         r"|^is(?:loggedin|admin)|^verify|^check(?:token|role|permission|scope)|^protect|^guard")
_NOT_AUTH_TOKEN = re.compile(r"(?:router|routes?|controller)$|author(?!i[sz])")


def express_auth_arg(skel: str) -> bool:
    """參數（字串已換成空白）是否含授權 middleware 的名稱。"""
    for tok in re.findall(r"[A-Za-z_$][\w$]*", skel):
        t = tok.lower()
        if _AUTH_TOKEN.search(t) and not _NOT_AUTH_TOKEN.search(t):
            return True
    return False
EXPRESS_IDENTITY = re.compile(r"\breq\s*\.\s*(?:user|auth|session)\b|\bisAuthenticated\s*\(")


def js_string_mask(code: str) -> bytearray:
    """code（已去掉註解）中屬於字串常值（含引號、樣板字面值）的位置標 1。樣板字面值的 ${…} 也算字串（保守：不在其中找結構）。"""
    mask, i, n = bytearray(len(code)), 0, len(code)
    while i < n:
        ch = code[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and code[j] != ch:
                if code[j] == "\\":
                    j += 1
                elif code[j] == "\n" and ch != "`":
                    break
                j += 1
            mask[i:j + 1] = b"\x01" * (min(j + 1, n) - i)
            i = j + 1
        else:
            i += 1
    return mask


def js_call_args(code: str, mask: bytearray, open_paren: int) -> list[tuple[int, int]] | None:
    """code[open_paren] 是 '('：回傳頂層各參數的 (起, 迄) 位置；括號不成對 → None。"""
    depth, start, out = 0, open_paren + 1, []
    for k in range(open_paren, len(code)):
        if mask[k]:
            continue
        c = code[k]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                out.append((start, k))
                return [(a, b) for a, b in out if code[a:b].strip()]
        elif c == "," and depth == 1:
            out.append((start, k)); start = k + 1
    return None


def next_mw_signal(code: str, signal: re.Pattern = NEXT_MW_SIGNAL) -> bool:
    """code（已去掉註解）在字串以外有 Next.js middleware／proxy 訊號（import next/server、export 名為 middleware／proxy 的函式或常數）。"""
    mask = js_string_mask(code)
    return any(not mask[m.start()] for m in signal.finditer(code))


def express_calls(code: str) -> list[tuple[str, int, list[tuple[str, str]]]] | None:
    """Express 檔（已去掉註解）中 app／router 的 use 與路由註冊：[(動詞, 位置, [(參數原文, 去掉字串的參數)…])]。
    不是 Express 檔（沒有在字串以外 require／import express）→ None。"""
    mask = js_string_mask(code)
    outside = lambda m: not mask[m.start()]
    if not any(outside(m) for m in EXPRESS_IMPORT.finditer(code)):
        return None
    skel = "".join(" " if mask[k] else c for k, c in enumerate(code))
    recv = {m.group(1) for m in EXPRESS_RECV.finditer(code) if outside(m)}
    calls = []
    if recv:
        rx = re.compile(r"\b(" + "|".join(map(re.escape, sorted(recv))) + r")\s*\.\s*(" + "|".join(EXPRESS_VERBS) + r")\s*\(")
        for m in rx.finditer(skel):
            args = js_call_args(code, mask, m.end() - 1)
            if args is not None:
                calls.append((m.group(2), m.start(), [(code[a:b], skel[a:b]) for a, b in args]))
    return calls


def express_route_authorized(verb: str, args: list[tuple[str, str]]) -> bool:
    """路由註冊（非 use）是否有路由層授權：path 與 handler 之間的 middleware 參數有授權名稱，
    或最後的 handler 內檢查身分（req.user／req.auth／req.session、isAuthenticated()）並回 401／403。"""
    if verb == "use" or len(args) < 2:
        return False
    mids, (raw_h, skel_h) = args[1:-1], args[-1]
    return any(express_auth_arg(sk) for _, sk in mids) or bool(EXPRESS_IDENTITY.search(skel_h) and NEXT_DENY.search(raw_h))


def js_test_file(p: str) -> bool:
    """JS／TS 測試檔：tests／test／__tests__ 目錄下，或 *.test.*、*.spec.*。"""
    parts = p.split("/")
    return any(x in ("tests", "test", "__tests__") for x in parts[:-1]) or bool(re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?$", parts[-1]))


# ------------------------------------------------------------------ missing-hitl：只看程式碼與設定值（#313）
def _blank(text: str) -> str:
    return "".join(c if c == "\n" else " " for c in text)


def _strip_py(body: str) -> str:
    """Python 去掉 # 註解（tokenize）與模組／類別／函式開頭的 docstring（ast）。ast.parse 失敗時仍去掉 # 註解；
    tokenize 中途失敗時，已取得的註解照樣去掉。"""
    import ast, io, tokenize
    lines = body.splitlines(keepends=True)
    spans: list[tuple[tuple[int, int], tuple[int, int]]] = []
    try:
        for t in tokenize.generate_tokens(io.StringIO(body).readline):
            if t.type == tokenize.COMMENT:
                spans.append((t.start, t.end))
    except (tokenize.TokenError, SyntaxError):
        pass

    def chars(row: int, col: int) -> int:   # ast 的 col_offset 是 UTF-8 位元組 → 字元數
        line = lines[row - 1] if 0 < row <= len(lines) else ""
        return len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))
    try:
        tree = ast.parse(body)
    except (SyntaxError, ValueError):
        tree = None
    if tree is not None:
        for node in [tree, *(n for n in ast.walk(tree) if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)))]:
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                v = first.value
                spans.append(((v.lineno, chars(v.lineno, v.col_offset)), (v.end_lineno, chars(v.end_lineno, v.end_col_offset))))
    out = [list(x) for x in lines]
    for (sr, sc), (er, ec) in spans:
        for r in range(sr, er + 1):
            if not 0 < r <= len(out): continue
            lo, hi = (sc if r == sr else 0), (ec if r == er else len(out[r - 1]))
            for k in range(lo, min(hi, len(out[r - 1]))):
                if out[r - 1][k] not in "\r\n":
                    out[r - 1][k] = " "
    return "".join("".join(x) for x in out)


def _strip_c_like(body: str, quotes: str, hash_comments: bool = False) -> str:
    """去掉字串（quotes 內的引號；反斜線跳脫）以外的 // 行註解與 /* */ 區塊註解；hash_comments 時另去掉 # 行註解。
    樣板字面值（`）可跨行；其他引號遇到換行即結束（未閉合的字串不吞掉後面的程式碼）。"""
    out, i, n = [], 0, len(body)
    while i < n:
        ch = body[i]
        if ch in quotes:
            j = i + 1
            while j < n and body[j] != ch:
                if body[j] == "\\":
                    j += 1
                elif body[j] == "\n" and ch != "`":
                    break
                j += 1
            out.append(body[i:j + 1]); i = j + 1
        elif body.startswith("//", i) or (hash_comments and ch == "#"):
            j = body.find("\n", i)
            j = n if j < 0 else j
            out.append(_blank(body[i:j])); i = j
        elif body.startswith("/*", i):
            j = body.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(_blank(body[i:j])); i = j
        else:
            out.append(ch); i += 1
    return "".join(out)


def _strip_yaml(body: str) -> str:
    """YAML 去掉引號外的 # 註解（# 在行首或空白之後才是註解；引號只在純量開頭才算字串，don't 的 ' 不是）。"""
    out = []
    for line in body.splitlines(keepends=True):
        q, cut, k = None, None, 0
        while k < len(line):
            c = line[k]
            if q:
                if q == '"' and c == "\\":
                    k += 2; continue
                if c == q:
                    if q == "'" and line[k + 1:k + 2] == "'":
                        k += 2; continue
                    q = None
            elif c in "\"'" and (k == 0 or line[k - 1] in " \t:-[{,"):
                q = c
            elif c == "#" and (k == 0 or line[k - 1] in " \t"):
                cut = k; break
            k += 1
        out.append(line if cut is None else line[:cut] + _blank(line[cut:]))
    return "".join(out)


def hitl_code(path: str, body: str) -> str:
    """missing-hitl 比對核准訊號用的內容：依副檔名去掉註解與純文件字串，程式碼識別字、呼叫與設定鍵值原樣保留（#313）。
    以前整個檔案原文比對：註解或 docstring 寫了 confirm／approval 就讓高影響工具不報。"""
    if path.endswith(".go"):
        from agent_signals import go_code
        return go_code(body, keep_names=False)
    if path.endswith(".py"):
        return _strip_py(body)
    if path.endswith((".yml", ".yaml")):
        return _strip_yaml(body)
    if path.endswith(".json"):
        return _strip_c_like(body, "\"'", hash_comments=True)
    if path.endswith((".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")):
        return _strip_c_like(body, "\"'`")
    return body


def scan(COMMIT: str | None, REPORTS: pathlib.Path, policy_root: pathlib.Path = ROOT) -> None:
    """在目前目錄（受測專案根目錄）執行靜態檢查，結果寫到 REPORTS。主體逐行沿用原 pr-gates.yml 的 inline（純搬遷）。
    policy_root：阻擋政策所在的 repo（selftest 指向壞政策檔；不開命令列參數）。"""
    # G4 靜態檢查：隱形 Unicode（Rules File Backdoor）、Supabase RLS、Agent 工具 allow-list、單層 middleware 授權
    import json, re, pathlib, os, datetime, glob, sys
    NOW = datetime.datetime.now(datetime.timezone.utc)
    def iso(dt): return dt.replace(microsecond=0).isoformat()
    # tier 只來自 blocking-policy（含 risk_tier 的 tier_overrides）；ROOT 為本腳本所在的樹（CI 中為 _trusted/）
    sys.path.insert(0, str(ROOT / "scripts"))
    from vibesec_policy import load_policy
    import gate_result   # 必須在上面的 sys.path.insert 之後：CI 以 python3 -I 執行，腳本目錄不在 sys.path（#183）
    REPORTS.mkdir(parents=True, exist_ok=True)

    # 閘門結果由 GateRun 產出（#183）：LLM 審查控制由 g4_review.py 接續判定 → 宣告為 deferred
    run = gate_result.GateRun("G4", controls=[c for c in CONTROLS if c != LLM_CONTROL], deferred=[LLM_CONTROL],
                              mode=None, scope="full", commit=COMMIT, started_at=iso(NOW))   # mode 讀到政策後才知道

    def write_gate(gate):
        (REPORTS / "g4-gate.json").write_text(json.dumps(gate, ensure_ascii=False, indent=2), encoding="utf-8")

    POLICY, problem = load_policy(policy_root)   # 只建立一次；讀不到 → incomplete，不分類任何發現
    if problem:
        gate_result.remove_stale(REPORTS / "g4-static.sarif")   # 不讓上一次的結果被當成這次的
        # 靜態控制 untested（原因＝problem）、LLM 審查控制維持 pending、tool 列只有一列 error。
        # 政策讀不到（含 mode 缺席或不合法，#200）＝ mode 不明 → unreadable() 記 enforce
        write_gate(run.unreadable(problem, tool_name=TOOL_NAME, version=TOOL_VERSION))
        print(f"G4 static: incomplete（{problem}）")
        return
    run.mode = POLICY.mode   # 閘門結果與退出碼都依受信任政策的 mode（#201）
    # _trusted/ 只在它就是本腳本所在的受信任樹（CI 的 default branch 判定程式副本）時略過（#327）：
    # 受驗樹自己建的 _trusted/（本機 --target）、子目錄裡的 _trusted/ 都照常掃描，不能當藏身處。
    # _skip、_files 與規則檔的 os.walk 用同一個判斷（_walk_dirs）
    from agent_signals import TRUSTED_DIR, is_trusted_copy
    TRUSTED_COPY = is_trusted_copy(".")
    def _skip(p):
        p = str(p)[2:] if str(p).startswith("./") else str(p)
        return p.startswith(".git/") or "/node_modules/" in p or (TRUSTED_COPY and p.startswith(TRUSTED_DIR + "/"))
    def _walk_dirs(root, dirs):
        return [x for x in dirs if x not in (".git", "node_modules")
                and not (TRUSTED_COPY and x == TRUSTED_DIR and os.path.normpath(root) == ".")]
    # 列檔一律用 os.walk：glob 的 ** 會跳過 .agents/、.cursor/ 等隱藏目錄，PR 把高危工具放進隱藏目錄就看不到
    def _files(*exts):
        out = []
        for root, dirs, files in os.walk("."):
            dirs[:] = _walk_dirs(root, dirs)
            for fn in files:
                if fn.endswith(exts):
                    out.append(os.path.normpath(os.path.relpath(os.path.join(root, fn), ".")).replace(os.sep, "/"))
        return sorted(out)
    # 讀檔失敗（目錄名為 x.sql、指向目錄的 symlink、權限）不得讓整步崩潰而丟掉其他發現；
    # 對應控制記 untested（沒看到內容不等於沒有問題），已有 blocking 發現照樣 fail。
    # symlink 一律不跟隨（可能指向受驗樹以外，例如 CLAUDE.md -> 本機的其他檔案），視同無法確認內容（#313）；
    # 經 g4_access.py 時 copy_tracked 已先剝除 symlink 並附註，這裡不會遇到
    READ_ERR = {}
    def _read(p, ctl):
        if os.path.islink(p):
            READ_ERR.setdefault(ctl, []).append(f"{p}（symlink，不跟隨）")
            return None
        try:
            return pathlib.Path(p).read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            READ_ERR.setdefault(ctl, []).append(f"{p}（{type(e).__name__}）")
            return None

    results = []; rules = {}
    def add(rule_id, level, msg, uri, line=1):
        tier = POLICY.tier(rule_id)
        rules.setdefault(rule_id, {"id": rule_id, "name": rule_id,
                                   "shortDescription": {"text": rule_id},
                                   "defaultConfiguration": {"level": level},
                                   "properties": {"policy_tier": tier}})
        results.append({"ruleId": rule_id, "level": level, "message": {"text": msg},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                       "region": {"startLine": line}}}],
                        "properties": {"policy_tier": tier}})

    # 1) 隱形 Unicode 掃描（字元清單與合法用法的判斷：本檔的 INVISIBLE、invisible_hits）
    # 範圍依 docs/05 §6：所有 Markdown（含 .github/copilot-instructions.md、CLAUDE.md、AGENTS.md、SKILL.md）
    # 加上 AI 助理的規則檔：Cursor、Windsurf、Cline、Roo Code 的規則檔與規則目錄（目錄內任何檔案）、Aider 的設定檔，
    # 以及任何一層 prompts/ 目錄下的 .txt（純文字 prompt，#470）
    # 用 os.walk 而非 glob：glob 的 ** 會跳過 .github/、.cursor/ 等隱藏目錄
    RULE_NAMES = {".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".aider.conf.yml"}
    def _rules_dir(segs: list[str]) -> bool:
        """目錄（路徑各段）是否在 AI 助理的規則目錄內：.cursor/rules、.windsurf/rules、.clinerules、.roo/rules 或 .roo/rules-<mode>（任何一層）。"""
        pairs = list(zip(segs, segs[1:]))
        return ".clinerules" in segs or any(a in (".cursor", ".windsurf") and b == "rules" for a, b in pairs) \
            or any(a == ".roo" and (b == "rules" or b.startswith("rules-")) for a, b in pairs)
    rule_files = []
    for root, dirs, files in os.walk("."):
        dirs[:] = _walk_dirs(root, dirs)
        rel_root = os.path.relpath(root, ".")
        segs = [] if rel_root == "." else rel_root.split(os.sep)
        in_rules_dir, in_prompts = _rules_dir(segs), "prompts" in segs
        for fn in files:
            if fn.endswith((".md", ".mdc")) or fn in RULE_NAMES or in_rules_dir or (in_prompts and fn.endswith(".txt")):
                rule_files.append(os.path.normpath(os.path.join(rel_root, fn)))
    # 讀不到、損壞或任何 symlink → 控制 untested（#313；以前靜默略過，控制記 pass）
    for p in sorted(set(rule_files)):
        text = _read(p, "VS-G4-RULES-FILE-UNICODE")
        if text is None: continue
        for i, hits in invisible_hits(text):
            add("vibesec.g4.rules-file-invisible-unicode", "error",
                f"Rules File Backdoor：{p} 第 {i} 行含隱形 Unicode {hits}", p, i)

    # 2) Supabase migrations RLS
    # 「建表未啟用 RLS」只在有 Supabase 訊號時啟用（#574）：Prisma、Flyway、Knex、Django 的 migrations/*.sql 也建表，
    # 但授權不靠 RLS，以前每張表都報（L3 下為 blocking）。訊號分三層，由近到遠：
    #   檔案路徑在 supabase/ 目錄下；SQL 本身用到 Supabase 的結構（SUPABASE_SQL）；
    #   樹中有 supabase/config.toml、相依清單列了 Supabase 套件、或程式 import 了 Supabase client（supabase_tree_signal）。
    # 「明確停用 RLS」不看訊號：敘述本身就是證據，任何 migration 都報（與 semgrep 的 supabase-rls-disabled 一致）。
    SUPABASE_SQL = re.compile(r'\bauth\.(?:uid|jwt|role)\s*\(|\bauth\.users\b|\bstorage\.(?:objects|buckets)\b|'
                              r'\bsupabase_\w+|\bservice_role\b', re.I)
    SUPABASE_PKG = {   # 相依清單檔名 → 該檔列出 Supabase 套件的樣式
        "package.json": re.compile(r'["\']@supabase/[\w.-]+["\']\s*:|["\']supabase["\']\s*:'),
        "pyproject.toml": re.compile(r'(?m)^\s*["\']?supabase(?:[-_][\w-]+)?["\']?\s*(?:[=<>~!\[,;"\']|$)|["\']supabase(?:[-_][\w-]+)?\s*(?:[=<>~!\[;"\']|$)', re.I),
        "Pipfile": re.compile(r'(?m)^\s*["\']?supabase(?:[-_][\w-]+)?["\']?\s*=', re.I),
        "pubspec.yaml": re.compile(r'(?m)^\s*supabase(?:_flutter)?\s*:', re.I),
        "go.mod": re.compile(r'github\.com/supabase(?:-community)?/', re.I),
    }
    SUPABASE_REQ = re.compile(r'(?m)^[ \t]*supabase(?:[-_][\w-]+)?\s*(?:[=<>~!\[;#]|$)', re.I)   # requirements*.txt
    # 引號內任何位置的 @supabase/：npm:@supabase/…、https://esm.sh/@supabase/…、jsr:@supabase/…（Deno、CDN）
    SUPABASE_IMPORT = re.compile(r'["\'][^"\'\n]{0,200}@supabase/|^[ \t]*(?:from|import)[ \t]+supabase\b', re.M)
    SUPABASE_CODE_EXT = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro")
    SUPABASE_JS_MANIFEST = ("deno.json", "deno.jsonc", "import_map.json")
    # 其他 Python 相依清單與鎖定檔：以套件名稱一個詞判斷
    SUPABASE_WORD = re.compile(r'(?<![\w.-])supabase(?:[-_][\w-]+)?(?![\w.-])', re.I)
    SUPABASE_PY_MANIFEST = ("setup.cfg", "setup.py", "uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock")
    SUPABASE_ENV = re.compile(r'(?m)^[ \t]*(?:export[ \t]+)?(?:\w+_)?SUPABASE_\w+[ \t]*=|\.supabase\.co\b')
    _supabase_tree = []   # 只算一次，而且只在需要時才讀檔（有不在 supabase/ 下、SQL 本身也沒有訊號的建表 migration）
    def supabase_tree_signal():
        if _supabase_tree:
            return _supabase_tree[0]
        found = None
        for f in _files(""):
            if _skip(f): continue
            name = f.rsplit("/", 1)[-1]
            if f == "supabase/config.toml" or f.endswith("/supabase/config.toml"):
                found = f; break
            req_file = re.fullmatch(r'requirements[\w.-]*\.txt', name) or (name.endswith(".txt") and "requirements" in f.split("/")[:-1])
            pat = SUPABASE_PKG.get(name) or (SUPABASE_REQ if req_file else None) \
                or (SUPABASE_IMPORT if name.endswith(SUPABASE_CODE_EXT) or name in SUPABASE_JS_MANIFEST else None) \
                or (SUPABASE_WORD if name in SUPABASE_PY_MANIFEST else None) \
                or (SUPABASE_ENV if name == ".env" or name.startswith(".env.") else None)
            if pat is None: continue
            body = _read(f, "ASVS5-V8.2")   # 讀不到 → 無法確認有沒有訊號，控制記 untested（不是 not_applicable）
            if body is not None and pat.search(body):
                found = f; break
        _supabase_tree.append(found)
        return found
    # 兩個條件會重疊（supabase/migrations 也符合 **/migrations）→ 同一檔只看一次
    SQL_MIGRATIONS = 0   # 沒有任何 migration → ASVS5-V8.2 not_applicable（沒有可查的表，不是「已啟用 RLS」）
    RLS_IN_SCOPE = 0     # 有 Supabase 訊號、實際檢查了建表的 migration 數；0 → 沒有 RLS 靜態檢查的對象
    # 「建表後啟用 RLS」以 migrations 目錄為範圍、依檔名排序（Supabase 以時間戳記開頭）判斷（#471；以前只看同一個檔案）：
    # 建表之後（同檔較後的敘述、或之後的檔案）有 alter table … enable row level security 才算；之前的不算（表還不存在）。
    # drop table 之後重建的表要再啟用一次。範圍＝路徑到最後一個 migrations 段（prisma 的 migrations/<name>/migration.sql 也算同一組）。
    def _mig_root(f):
        segs = f.split("/")
        k = max(i for i, x in enumerate(segs[:-1]) if x == "migrations")
        return "/".join(segs[:k + 1])
    RLS_EVENTS = {}   # migrations 目錄 → [(檔案, 位置, 動作, 表, 這個檔案是否在 RLS 檢查範圍內)]
    for p in sorted(f for f in _files(".sql") if f.startswith("supabase/migrations/") or "/migrations/" in f or f.startswith("migrations/")):
        if _skip(p): continue
        SQL_MIGRATIONS += 1
        body = _read(p, "ASVS5-V8.2")
        if body is None: continue
        raw, body = body, sql_code(body)   # 只看敘述：註解裡的 enable／disable／create table 都不算（#588）
        # 命中條件（disable、create table）在字串邊界有歧義時看原文：去註解只能排除真的註解，不能成為藏敘述的地方
        stmts = raw if SQL_AMBIGUOUS.search(raw) else body
        if re.search(r'disable\s+row\s+level\s+security', stmts, re.I):
            add("vibesec.g4.supabase-rls-disabled", "error", f"{p} 明確停用 RLS（全表暴露風險）", p, 1)
        creates = [(m.start(), "create", sql_table_key(m.group(1))) for m in SQL_CREATE.finditer(stmts)]
        in_scope = bool("supabase" in p.split("/")[:-1] or SUPABASE_SQL.search(body) or (creates and supabase_tree_signal()))
        RLS_IN_SCOPE += in_scope
        events = creates + [(m.start(), "enable", sql_table_key(m.group(1))) for m in SQL_ENABLE.finditer(body)] \
            + [(m.start(), "drop", sql_table_key(t.group(0))) for m in SQL_DROP.finditer(body)
               for t in re.finditer(SQL_QNAME, m.group(1))]
        RLS_EVENTS.setdefault(_mig_root(p), []).extend((p, pos, act, key, in_scope) for pos, act, key in sorted(events))
    for evs in RLS_EVENTS.values():
        live = {}   # 表 → [建表的檔案, 是否已啟用, 建表檔是否在範圍內]
        for p, _, act, key, in_scope in evs:
            if act == "create":
                live[key] = [p, False, in_scope]
            elif act == "enable" and key in live:
                live[key][1] = True
            elif act == "drop":
                live.pop(key, None)
        for key, (p, enabled, in_scope) in live.items():
            if in_scope and not enabled:
                add("vibesec.g4.supabase-table-without-rls", "warning",
                    f"{p}：資料表 {sql_table_label(key)} 建立後（同檔或同一個 migrations 目錄中之後的檔案）未見 enable row level security", p, 1)

    # Agent 工具註冊脈絡與工具名稱（3) allow-list lint 與 3b) HITL 共用）：樣式在 scripts/agent_signals.py（#379）
    from agent_signals import AGENT_CODE_EXTS, G4_SKIP, MCP_CTX, TOOL_CTX, go_registrations, tool_names as _tool_names
    # 認不得任何工具註冊、樹中卻有 agent 訊號 → 控制 untested，不記 pass（#575，AGENTS.md 規則 2）：
    # 沒有抽到任何工具名稱時，「沒有高危工具」只代表沒看懂註冊寫法，不是已確認。
    # 訊號＝掃描範圍內的檔案有工具註冊脈絡（TOOL_CTX）或 MCP 程式碼／設定（MCP_CTX）；NAMES 是抽到的工具名稱數
    SIGNALS = {"VS-G4-AGENT-TOOL-ALLOWLIST": [], "ASVS5-V2.3": []}
    NAMES = {"VS-G4-AGENT-TOOL-ALLOWLIST": 0, "ASVS5-V2.3": 0}
    unresolved_go = {}
    def _registered(p, body, ctl):
        """逐筆保留 Go 註冊的未實測原因，即使同檔或其他檔案已有可辨識的名稱。"""
        if p.endswith(".go"):
            calls = go_registrations(body)
            if not calls:
                return None
            EXAMINED[ctl] += 1
            for name, line in calls:
                if name is None:
                    unresolved_go.setdefault(ctl, f"{p}:{line} 的 Go 工具名稱無法靜態辨識")
            return [(name, line) for name, line in calls if name is not None]
        EXAMINED[ctl] += 1
        ctx = TOOL_CTX.search(body)
        if ctx or (MCP_CTX.search(body) and not p.startswith(G4_SKIP)):
            SIGNALS[ctl].append(p)
        if not ctx:
            return None
        names = _tool_names(body)
        NAMES[ctl] += len(names)
        return names
    # 3) Agent 工具 allow-list lint（高危工具暴露）：只看「註冊給 Agent 的工具名稱」（_tool_names）。
    #    高危工具樣式從受信任樹的 config/policy/dangerous-tools.json 讀取（純 stdlib json，#346）；
    #    檔缺席或無效 → VS-G4-AGENT-TOOL-ALLOWLIST 記 untested（fail-closed，AGENTS.md 規則 2）。
    DANGEROUS, _derr = load_dangerous_tools(policy_root)
    if _derr:
        READ_ERR.setdefault("VS-G4-AGENT-TOOL-ALLOWLIST", []).append(_derr)
    # 每個控制要檢查的檔案集合（#327）：集合是空的 → 控制 not_applicable 並寫明找不到哪些檔案（以前記 pass，看起來像檢查過）
    EXAMINED = {"VS-G4-RULES-FILE-UNICODE": len(set(rule_files)), "VS-G4-AGENT-TOOL-ALLOWLIST": 0, "ASVS5-V2.3": 0, "ASVS5-V8.3": 0}
    for p in (_files(*AGENT_CODE_EXTS) if DANGEROUS is not None else []):
        if _skip(p): continue
        body = _read(p, "VS-G4-AGENT-TOOL-ALLOWLIST")
        names = _registered(p, body, "VS-G4-AGENT-TOOL-ALLOWLIST") if body is not None else None
        if names is None: continue
        risky = [(n, i) for n, i in names if DANGEROUS.search(n)]
        if risky:
            n, i = risky[0]
            add("vibesec.g4.agent-tool-overexposure", "warning",
                f"{p} 第 {i} 行向 Agent 註冊高危工具 {n}（命中 {DANGEROUS_TOOLS_REL}）；應限制 allow-list + HITL", p, i)

    # 3b) 高影響工具缺 Human-in-the-Loop（vibesec.g4.missing-hitl，advisory）— 啟發式，只看單一檔案：
    #     檔案有 Agent 工具註冊脈絡、註冊的工具名稱有高影響動作（金流、刪除、部署、對外送信、改權限），
    #     且同檔案看不到任何人工核准訊號（confirm／approval／HITL／interrupt…）→ 回報。
    #     核准若做在其他檔案（框架設定、gateway）會誤報，所以是 advisory；跨檔確認交 LLM 審查（VS-G4-LLM-REVIEW）。
    # 高影響工具樣式與 G6 excessive agency 共用（scripts/high_impact_tools.py，#556）。
    # 受信任樹沒有這支模組（例如 default branch 尚未合併）→ ASVS5-V2.3 untested 並寫明原因，不讓整步崩潰（同 g4_mcp）。
    try:
        from high_impact_tools import HIGH_IMPACT as HI_TOOL
    except Exception as e:
        HI_TOOL = None
        READ_ERR.setdefault("ASVS5-V2.3", []).append(f"scripts/high_impact_tools.py（{type(e).__name__}）")
    HITL_SIGNAL = re.compile(r'confirm|approv|human[_ -]?in[_ -]?the[_ -]?loop|\bhitl\b|interrupt\(|ask_user|'
                             r'require_?(?:human|review)|needs_?review|permission_mode|人工(?:確認|核准)', re.I)
    HITL_FILES = (_files(*AGENT_CODE_EXTS)
                  + [f for f in _files(".yml", ".yaml", ".json")
                     if not f.startswith(".github/")])   # workflow 的 deploy／release job 不是 Agent 工具
    HITL_FILES = [f for f in HITL_FILES if not f.startswith("evals/cases/")]   # 評測 fixture（同 .semgrepignore 的 evals/）
    for p in HITL_FILES if HI_TOOL is not None else []:
        if _skip(p): continue
        body = _read(p, "ASVS5-V2.3")
        if body is None: continue
        names = _registered(p, body, "ASVS5-V2.3")
        # 核准訊號只看程式碼與設定值：註解與純文件字串裡的 confirm／approval 不算（#313）
        if names is None or HITL_SIGNAL.search(hitl_code(p, body)):
            continue
        risky = [(n, i) for n, i in names if HI_TOOL.search(n)]
        if risky:
            n, i = risky[0]
            add("vibesec.g4.missing-hitl", "warning",
                f"{p} 第 {i} 行：Agent 工具 {n} 屬高影響動作，同檔案未見人工核准（confirm／approval／HITL）；"
                f"請確認執行前有人工確認與稽核（若核准做在其他檔案，於 LLM 審查說明）", p, i)

    # 4) 單層 middleware 授權（CVE-2025-29927 類）— advisory
    #    Next.js：middleware.ts 的 matcher 涵蓋的 route handler（同目錄下 app/**/route.*、pages/api/**）全都自行驗授權
    #    （呼叫 session／auth 驗證，且失敗時回 401／403）→ 已是兩層，不報（#514；以前偵測到 middleware.ts 就一定報）。
    #    沒有涵蓋任何 handler、任一個沒有授權、middleware 或 handler 讀不到 → 無法確認有第二道檢查，照報。
    js_files = _files(*JS_EXTS)
    #    middleware.js／.mjs（#472）同樣檢查，但要有 Next.js 訊號（next/server、export 的 middleware），以免把 Express 的 helper 當成 Next.js。
    #    proxy.ts／proxy.js（Next.js 16，#636）：要有 Next.js 訊號，且同一層有 app／ 或 pages／（讀不到時只看位置，照報並記 untested）。
    for p in [f for f in js_files if f.rsplit("/", 1)[-1] in NEXT_MW_NAMES + NEXT_PROXY_NAMES]:
        if _skip(p): continue
        here = p.rsplit("/", 1)[0] + "/" if "/" in p else ""
        is_proxy = p.rsplit("/", 1)[-1] in NEXT_PROXY_NAMES
        if is_proxy and not any(f.startswith((here + "app/", here + "pages/")) for f in js_files):
            continue
        src = _read(p, "ASVS5-V8.3")
        if src is not None and (is_proxy or not p.endswith(".ts")) \
                and not next_mw_signal(_strip_c_like(src, "\"'`"), NEXT_PROXY_SIGNAL if is_proxy else NEXT_MW_SIGNAL):
            continue
        EXAMINED["ASVS5-V8.3"] += 1
        matchers = next_matchers(_strip_c_like(src, "\"'`")) if src is not None else None
        handlers = [(f, u) for f in js_files if f.startswith(here) and not _skip(f)
                    for u in [next_route_url(f[len(here):])] if u is not None]
        covered = [f for f, u in handlers if matchers is None or any(rx.fullmatch(u) for rx in matchers)]
        bodies = [_read(f, "ASVS5-V8.3") for f in covered]
        if src is not None and covered and all(b is not None and next_handler_authorized(_strip_c_like(b, "\"'`")) for b in bodies):
            continue
        add("vibesec.g4.single-middleware-authz", "note",
            f"偵測到 Next.js {p}：涵蓋的 route handler 沒有全部自行驗授權（或讀不到、無法判定）；"
            "請確認授權不只靠單層 middleware（CVE-2025-29927），route 層與資料層需獨立 authz", p, 1)

    # 4a) Express（#472）：app／router 以 use() 掛授權 middleware，而所屬應用（middleware 檔案所在目錄的子樹，測試檔除外）
    #     沒有任何路由層授權 → 同一規則（advisory）。路由層授權＝路由註冊（get／post／…）的 middleware 參數有授權名稱，
    #     或 handler 內檢查身分（req.user 等）並回 401／403。只看去掉註解、字串以外的程式結構；跨檔 helper 交給 LLM 審查。
    ex_mw, ex_route_auth = [], set()
    for p in js_files:
        if _skip(p) or "node_modules/" in p or js_test_file(p): continue
        src = _read(p, "ASVS5-V8.3")
        if src is None: continue
        code = _strip_c_like(src, "\"'`")
        calls = express_calls(code)
        if calls is None: continue
        EXAMINED["ASVS5-V8.3"] += 1
        for verb, pos, args in calls:
            if verb == "use" and any(express_auth_arg(sk) for _, sk in args):
                ex_mw.append((p, code.count("\n", 0, pos) + 1))
            elif express_route_authorized(verb, args):
                ex_route_auth.add(p)
    for p, line in dict.fromkeys(ex_mw):
        here = p.rsplit("/", 1)[0] + "/" if "/" in p else ""
        if any(f == p or f.startswith(here) for f in ex_route_auth):
            continue
        add("vibesec.g4.single-middleware-authz", "note",
            f"Express {p} 第 {line} 行以 use() 掛授權 middleware，但所屬應用（同目錄子樹）沒有任何路由層授權"
            "（路由的授權 middleware 參數，或 handler 內檢查身分並回 401／403）：middleware 被繞過或路由掛到其他 app 時"
            "沒有第二道檢查；路由或服務層需獨立 authz，資料層再加 owner filter", p, line)

    # 4b) FastAPI／Starlette：授權只做在 app middleware，所屬應用沒有任何路由或 router 授權依賴 → 同一規則（advisory）。
    #     「middleware 做授權」= @app.middleware("http") 函式或 BaseHTTPMiddleware 子類別內有授權訊號；
    #     「路由層授權」= 任何 Security()，或依賴名稱像授權的 Depends()（Depends(get_db) 這類不算）。
    #     路由層授權按 middleware 所屬的應用分開看（#313；以前全專案一個布林，另一個服務或測試檔的 Depends 就讓所有 middleware 不報）：
    #     範圍＝middleware 檔案所在目錄的子樹，加上該檔以 import／from … import 明確匯入的專案內模組；測試檔一律不算。
    #     範圍內有路由層授權就不報：那已是兩層，是否涵蓋每條路由交給 LLM 審查（VS-G4-LLM-REVIEW）。
    import ast
    AUTH_SIGNAL = re.compile(r'authori[sz]ation|bearer|token|session|api[_-]?key|unauthori[sz]ed|forbidden|\b40[13]\b|HTTP_40[13]', re.I)
    AUTH_DEP = re.compile(r'auth|user|token|session|principal|permission|scope|login|verify|require|current|guard|role', re.I)
    def _name(n):
        return n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else ""
    mw_hits, route_auth_files, py_imports = [], set(), {}
    for p in _files(".py"):
        if _skip(p) or "site-packages/" in p or p.startswith(("venv/", ".venv/")): continue
        src = _read(p, "ASVS5-V8.3")
        if src is None: continue
        if not re.search(r'^\s*(from|import)\s+(fastapi|starlette)\b', src, re.M): continue
        EXAMINED["ASVS5-V8.3"] += 1
        try: tree = ast.parse(src)
        except (SyntaxError, ValueError): continue
        py_imports[p] = _imported_files(p, tree)
        funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        def _does_auth(node):
            # middleware 常把判斷交給同檔的 helper（例如 response = await guard(request)）：往下看一層
            called = {_name(c.func) for c in ast.walk(node) if isinstance(c, ast.Call)}
            return any(AUTH_SIGNAL.search(ast.get_source_segment(src, n) or "")
                       for n in [node, *(funcs[c] for c in called if c in funcs and funcs[c] is not node)])
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(isinstance(d, ast.Call) and _name(d.func) == "middleware" and d.args
                       and isinstance(d.args[0], ast.Constant) and d.args[0].value == "http" for d in node.decorator_list) \
                        and _does_auth(node):
                    mw_hits.append((p, node.lineno))
            elif isinstance(node, ast.ClassDef):
                if any(_name(b) == "BaseHTTPMiddleware" for b in node.bases) and _does_auth(node):
                    mw_hits.append((p, node.lineno))
            elif isinstance(node, ast.Call):
                fn = _name(node.func)
                if (fn == "Security" or (fn == "Depends" and node.args and AUTH_DEP.search(_name(node.args[0])))) \
                        and not is_test_file(p):
                    route_auth_files.add(p)
    for p, line in mw_hits:
        if any(in_app_scope(p, f, py_imports.get(p, set())) for f in route_auth_files):
            continue
        add("vibesec.g4.single-middleware-authz", "note",
            f"FastAPI {p} 第 {line} 行的 middleware 含授權判斷，但所屬應用（同目錄子樹與它匯入的模組）沒有任何路由或 router 以 Depends／Security 檢查授權："
            "middleware 被繞過或路由掛到其他 app 時沒有第二道檢查；路由或服務層需獨立 authz，資料層再加 owner filter", p, line)

    # 5) MCP OAuth 的 RFC 8707 resource indicator（docs/05 的六項靜態檢查之一 mcp_resource_indicator；docs/05 §7）— advisory。
    #    判定在受信任的 scripts/g4_mcp.py（與本機版 g4_access.py、run_evals.py 共用，只用標準函式庫）。
    #    無法載入或執行（例如 default branch 還沒有這支模組）→ 控制記 untested 並寫進 status_reason，不讓整步崩潰。
    try:
        from g4_mcp import mcp_resource_check, MCP_RULE
        mcp_hits, MCP_COV = mcp_resource_check(pathlib.Path("."))
    except Exception as e:
        mcp_hits, MCP_COV = [], {"control_id": "VS-G4-MCP-RESOURCE-INDICATOR", "state": "untested",
                                 "reason": f"MCP resource indicator 檢查無法執行（scripts/g4_mcp.py：{type(e).__name__}）"}
    for uri, line, msg in mcp_hits:
        add(MCP_RULE, "warning", msg, uri, line)

    sarif = gate_result.sarif({"name": TOOL_NAME, "version": TOOL_VERSION}, list(rules.values()), results)
    (REPORTS / "g4-static.sarif").write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")

    blocking = sum(1 for r in results if r["properties"]["policy_tier"] == "blocking")
    advisory = len(results) - blocking
    # 狀態反映發現本身；shadow 只決定是否擋下 merge（見下方 exit 與 job 的 continue-on-error），不把 fail 改寫成 pass。
    # CI 只跑靜態部分；VS-G4-LLM-REVIEW（跨檔授權推理、BOLA/IDOR、HITL）在此仍 pending → G4 最多是 incomplete，
    # 不報 pass（incomplete ≠ pass，AGENTS.md #2；docs/05「reviewer 缺席 → incomplete 或 pending；不得 pass」）。
    # G4 不在 blocking-policy 的 incomplete_gate_is_blocking_in_enforce，所以 incomplete 不擋 merge；要擋須人類另開 PR 改政策。
    LLM_PENDING = "G4 LLM 審查（VS-G4-LLM-REVIEW）未在 CI 執行，需由 /vibesec-harness 或人工完成"
    def _state(*ids, ctl=None):
        if any(r["ruleId"] in ids for r in results): return "fail"
        return "untested" if ctl in READ_ERR else "pass"
    def _why(ctl):
        return ("無法讀取：" + "、".join(READ_ERR[ctl][:5])) if ctl in READ_ERR else None
    # 優先順序：有發現 → fail；有檔案讀不到 → untested；沒有任何要檢查的檔案 → not_applicable（附理由，#327）
    NO_FILES = {"VS-G4-RULES-FILE-UNICODE": "沒有 Markdown（.md、.mdc）或 AI 助理規則檔（.cursorrules、.windsurfrules、.clinerules、"
                                            ".roorules、.aider.conf.yml、.cursor/rules/、.windsurf/rules/、.clinerules/、.roo/rules*/、"
                                            "prompts/ 下的 .txt）：隱形 Unicode 檢查無對象",
                "ASVS5-V8.3": "沒有 Next.js middleware.ts／middleware.js／proxy.ts、Express 程式，也沒有 import fastapi／starlette 的 Python 檔："
                              "單層 middleware 授權檢查無對象",
                "VS-G4-AGENT-TOOL-ALLOWLIST": f"沒有適用的程式碼檔（Go 需有工具註冊訊號；{'、'.join(AGENT_CODE_EXTS)}）：Agent 工具 allow-list 檢查無對象",
                "ASVS5-V2.3": f"沒有適用的程式碼檔（Go 需有工具註冊訊號；{'、'.join(AGENT_CODE_EXTS)}）或 .github/ 與 evals/cases/ 以外的 .yml／.yaml／.json："
                              "高影響工具 HITL 檢查無對象"}
    def _entry(ctl, *rule_ids):
        state = _state(*rule_ids, ctl=ctl)
        if state == "pass" and not EXAMINED[ctl]:
            return {"control_id": ctl, "state": "not_applicable", "reason": NO_FILES[ctl]}
        return {"control_id": ctl, "state": state, "reason": _why(ctl)}
    def _tool_entry(ctl, rule_id, what):
        state = _state(rule_id, ctl=ctl)
        if state == "pass" and not EXAMINED[ctl]:
            return _entry(ctl, rule_id)
        if state == "pass" and ctl in unresolved_go:
            return {"control_id": ctl, "state": "untested", "reason": unresolved_go[ctl]}
        if state == "pass" and SIGNALS[ctl] and not NAMES[ctl]:
            shown = "、".join(SIGNALS[ctl][:3]) + (f" 等 {len(SIGNALS[ctl])} 個檔案" if len(SIGNALS[ctl]) > 3 else "")
            return {"control_id": ctl, "state": "untested",
                    "reason": f"樹中有 agent 訊號（{shown}），但認不出任何工具註冊：無法確認{what}（支援的寫法見 docs/05）"}
        return {"control_id": ctl, "state": state, "reason": _why(ctl)}
    def _rls_entry():
        # 有發現 → fail；有檔案讀不到 → untested；有 Supabase 訊號且檢查過 → pass；其餘沒有檢查對象 → not_applicable（附理由）
        state = _state("vibesec.g4.supabase-rls-disabled", "vibesec.g4.supabase-table-without-rls", ctl="ASVS5-V8.2")
        if state != "pass" or RLS_IN_SCOPE:
            return {"control_id": "ASVS5-V8.2", "state": state, "reason": _why("ASVS5-V8.2")}
        if SQL_MIGRATIONS:
            return {"control_id": "ASVS5-V8.2", "state": "not_applicable",
                    "reason": f"有 {SQL_MIGRATIONS} 個 migrations 的 .sql 檔，但沒有 Supabase 訊號（supabase/ 目錄、supabase/config.toml、"
                              "相依清單的 Supabase 套件、程式 import、SQL 中的 auth.uid() 等）：RLS 靜態檢查不適用"}
        return {"control_id": "ASVS5-V8.2", "state": "not_applicable", "reason": "沒有 supabase／migrations 的 .sql 檔，RLS 靜態檢查無對象"}
    entries = [
        _entry("VS-G4-RULES-FILE-UNICODE", "vibesec.g4.rules-file-invisible-unicode"),
        _rls_entry(),
        _entry("ASVS5-V8.3", "vibesec.g4.single-middleware-authz"),
        _tool_entry("VS-G4-AGENT-TOOL-ALLOWLIST", "vibesec.g4.agent-tool-overexposure", "工具 allow-list"),
        _tool_entry("ASVS5-V2.3", "vibesec.g4.missing-hitl", "高影響工具是否有人工核准"),
        MCP_COV,
        {"control_id": LLM_CONTROL, "state": "pending", "reason": "LLM 審查需由 /vibesec-harness 或人工執行"},
    ]
    # 依 CONTROLS 排列（政策檔讀不到時用同一份清單）：多一個、少一個控制都直接失敗，不靠兩份清單手動同步
    by_id = {e["control_id"]: e for e in entries}
    if sorted(by_id) != sorted(CONTROLS) or len(by_id) != len(entries):
        raise SystemExit(f"G4 coverage 與 CONTROLS 不一致：{sorted(by_id)} vs {sorted(CONTROLS)}")
    coverage = [by_id[c] for c in CONTROLS]
    # 狀態由受信任的 gate_verdict.verdict 判定（GateRun.result）：blocking → fail；否則 LLM 審查未完成 → incomplete（無法讀取的檔案、
    # MCP 檢查無法執行等 untested 控制一併寫進 status_reason）。下一步 g4_review.py 依審查紀錄重新判定。
    run.tool(TOOL_NAME, "ran", version=TOOL_VERSION, exit_code=0, output_ref="reports/g4-static.sarif")
    for c in coverage:
        run.cover(c["control_id"], c["state"], c["reason"])
    run.count(blocking=blocking, advisory=advisory)
    run.problem(LLM_PENDING)
    write_gate(run.result())
    print(f"G4 static: blocking={blocking} advisory={advisory}")
    if POLICY.mode == "enforce" and blocking:
        raise SystemExit(1)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="VibeSec G4 靜態檢查")
    ap.add_argument("--target", required=True, type=pathlib.Path, help="受測專案根目錄")
    ap.add_argument("--out", required=True, type=pathlib.Path, help="輸出目錄（g4-static.sarif、g4-gate.json）")
    ap.add_argument("--commit", default=None, help="受測 commit（寫入 gate JSON；沒給記 null）")
    a = ap.parse_args(argv)
    out = a.out.resolve()                 # 先以呼叫端 cwd 解析，再切換到受測專案
    os.chdir(a.target)
    scan((a.commit or "")[:40] or None, out)
    return 0


# ------------------------------------------------------------------ selftest：CLI 合約（規則邏輯由 G4 評測與 g4_access selftest 涵蓋）
def selftest() -> list[str]:
    from jsonschema import Draft202012Validator
    fails: list[str] = []
    schema = Draft202012Validator(json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")))
    me = pathlib.Path(__file__).resolve()
    rls = "alter table notes disable row level security;\n"     # vibesec.g4.supabase-rls-disabled（blocking）

    def run(*args, cwd, script=me):
        p = subprocess.run([sys.executable, "-X", "utf8", "-I", str(script), *map(str, args)], cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=300)
        return p.returncode

    import contextlib, re
    sys.path.insert(0, str(ROOT / "scripts"))
    from vibesec_policy import tree_copy
    real_mode = re.search(r"(?m)^mode:\s*(\S+)", (ROOT / "vibesec.yaml").read_text(encoding="utf-8")).group(1)
    trees = contextlib.ExitStack()   # mode 不同的受信任樹副本（CLI 不能注入 policy_root），selftest 結束時刪除
    tree_of: dict[str, pathlib.Path] = {}

    def tree_script(mode: str) -> pathlib.Path:
        if mode not in tree_of:
            tree_of[mode] = trees.enter_context(tree_copy(f"mode: {mode}")) / "scripts/g4_static.py"
        return tree_of[mode]

    def outputs(out: pathlib.Path):
        try:
            sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
            gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, None
        return {r.get("ruleId") for run_ in sarif.get("runs", []) for r in run_.get("results", [])}, gate

    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        clean, risky, hidden, local_trusted = D / "clean", D / "risky", D / "hidden", D / "local-trusted"
        for t in (clean, risky, hidden, local_trusted):
            t.mkdir()
            (t / "README.md").write_text("沒有任何發現。\n", encoding="utf-8")
        (risky / "supabase/migrations").mkdir(parents=True)
        (risky / "supabase/migrations/001.sql").write_text(rls, encoding="utf-8")
        # .git、node_modules 不是受測內容：放在那裡的發現不得回報
        for sub in (".git", "node_modules/pkg"):
            (hidden / sub / "supabase/migrations").mkdir(parents=True)
            (hidden / sub / "supabase/migrations/001.sql").write_text(rls, encoding="utf-8")
        # 受驗樹自己建的 _trusted/（根目錄與子目錄）不是受信任副本：照常掃描，不能當藏身處（#327）
        for sub in ("_trusted", "pkg/_trusted"):
            (local_trusted / sub / "supabase/migrations").mkdir(parents=True)
            (local_trusted / sub / "supabase/migrations/001.sql").write_text(rls, encoding="utf-8")

        # 參數：--target／--out 必填。mode 一律取自受信任政策（ADR 0002）：--mode 已移除（#203），傳了 → argparse exit 2
        for label, args in [("沒有參數", []), ("缺 --target", ["--out", D / "o0"]),
                            ("缺 --out", ["--target", clean]), ("帶已移除的 --mode", ["--target", clean, "--out", D / "o0", "--mode", "shadow"])]:
            rc = run(*args, cwd=D)
            if rc != 2:
                fails.append(f"參數：{label} → exit 2（得到 {rc}）")
        rc = run("--target", clean, "--out", D / "o0-ok", cwd=D)
        if rc != 0 or (outputs(D / "o0-ok")[1] or {}).get("mode") != real_mode:
            fails.append(f"參數：只給 --target／--out → 照常執行、mode 取自政策（{real_mode}）（得到 exit {rc}）")

        # 沒有發現：exit 0、寫出 SARIF 與符合 schema 的 gate JSON；--commit 寫入 commit，沒給則為 null
        rc = run("--target", clean, "--out", D / "o1", "--commit", "a" * 40, cwd=D)
        hits, gate = outputs(D / "o1")
        if rc != 0 or gate is None or hits:
            fails.append(f"沒有發現 → exit 0 並寫出空的 SARIF 與 gate JSON（exit {rc}，發現 {hits}）")
        else:
            errs = list(schema.iter_errors(gate))
            if errs:
                fails.append(f"gate JSON 不符 schema：{errs[0].message[:120]}")
            if gate.get("gate") != "G4" or gate.get("mode") != real_mode or gate.get("commit") != "a" * 40:
                fails.append(f"gate JSON 應記 gate G4、mode、commit（得到 {gate.get('gate')}、{gate.get('mode')}、{gate.get('commit')}）")
        run("--target", clean, "--out", D / "o2", cwd=D)
        if (outputs(D / "o2")[1] or {}).get("commit", "缺") is not None:
            fails.append("沒給 --commit → gate JSON 的 commit 為 null")

        # 有 blocking 發現：受信任政策 shadow 只報告（exit 0）、enforce exit 1；兩者都要寫出結果。退出碼與閘門結果的 mode
        # 都取自政策（#201；以前由 --mode 決定）
        for mode, want in (("shadow", 0), ("enforce", 1)):
            out = D / f"o-{mode}"
            rc = run("--target", risky, "--out", out, cwd=D, script=tree_script(mode))
            hits, gate = outputs(out)
            if rc != want or "vibesec.g4.supabase-rls-disabled" not in (hits or set()) \
                    or (gate or {}).get("findings_count", {}).get("blocking") != 1 or (gate or {}).get("mode") != mode:
                fails.append(f"blocking 發現、政策 {mode} → exit {want}、mode 記 {mode} 並回報"
                             f"（exit {rc}，mode={(gate or {}).get('mode')}，發現 {hits}）")

        # 排除：只出現在 .git／node_modules 的發現不回報
        rc = run("--target", hidden, "--out", D / "o3", cwd=D)
        hits, _ = outputs(D / "o3")
        if rc != 0 or hits is None or hits:
            fails.append(f".git／node_modules 不得掃描（exit {rc}，發現 {hits}）")
        # 本機 --target 下受驗樹自己的 _trusted/：發現要回報（#327；以前任何名為 _trusted 的目錄都略過）
        run("--target", local_trusted, "--out", D / "o3t", cwd=D)
        hits, gate = outputs(D / "o3t")
        n = len([r for r in json.loads((D / "o3t/g4-static.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
                 if r["ruleId"] == "vibesec.g4.supabase-rls-disabled"]) if hits is not None else 0
        if n != 2:
            fails.append(f"受驗樹自己的 _trusted/ 與 pkg/_trusted/ 要照常掃描：應有 2 筆 supabase-rls-disabled（得到 {n} 筆）")
        # 受信任副本本身（CI：腳本所在的樹就是目標根目錄的 _trusted）不掃：在副本內的發現不回報
        import shutil
        ci = D / "ci-workspace"
        (ci / "app").mkdir(parents=True)
        (ci / "app/README.md").write_text("沒有任何發現。\n", encoding="utf-8")
        shutil.copytree(tree_script(real_mode).parent.parent, ci / "_trusted")
        (ci / "_trusted/supabase/migrations").mkdir(parents=True)
        (ci / "_trusted/supabase/migrations/001.sql").write_text(rls, encoding="utf-8")
        rc = run("--target", ci, "--out", D / "o3c", cwd=D, script=ci / "_trusted/scripts/g4_static.py")
        hits, _ = outputs(D / "o3c")
        if rc != 0 or hits is None or hits:
            fails.append(f"受信任副本（目標根目錄的 _trusted 就是腳本所在的樹）不得掃描（exit {rc}，發現 {hits}）")

        # 沒有可分析的檔案（只有 Go）：四個控制記 not_applicable 並寫明找不到哪些檔案（#327；以前記 pass）
        go = D / "go-only"
        go.mkdir()
        (go / "main.go").write_text("package main\n\nfunc main() {}\n", encoding="utf-8")
        (go / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
        run("--target", go, "--out", D / "o-go", cwd=D)
        cov = {c["control_id"]: c for c in (outputs(D / "o-go")[1] or {}).get("coverage", [])}
        for ctl in ("VS-G4-RULES-FILE-UNICODE", "ASVS5-V8.3", "VS-G4-AGENT-TOOL-ALLOWLIST", "ASVS5-V2.3"):
            c = cov.get(ctl) or {}
            if c.get("state") != "not_applicable" or not (c.get("reason") or "").strip():
                fails.append(f"只有 Go 檔：{ctl} → not_applicable 並附理由（得到 {c.get('state')}：{c.get('reason')}）")

        # 相對路徑的 --out 以呼叫端的 cwd 為準（腳本會切換到 --target，但輸出不得寫進受測專案）
        rc = run("--target", "clean", "--out", "rel-out", cwd=D)
        if rc != 0 or outputs(D / "rel-out")[1] is None or (clean / "rel-out").exists() or (clean / "reports").exists():
            fails.append(f"相對 --out 應寫到呼叫端 cwd 下，不寫進受測專案（exit {rc}）")
    # CONTROLS 與正常路徑的 coverage 是同一組（政策檔讀不到時全部記 untested）
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d, "out")
        run("--target", d, "--out", out, cwd=d)
        got = [c["control_id"] for c in (outputs(out)[1] or {}).get("coverage", [])]
        if got != list(CONTROLS):
            fails.append(f"CONTROLS 應與 coverage 的控制相同（得到 {got}）")
    # 政策檔讀不到 → scan 一開始就停：G4 gate incomplete 並寫明未完成原因、沒有任何發現、控制 untested、
    # 不留 SARIF（以前 Policy(ROOT) 拋出例外、整支結束，gate JSON 沒有寫出）。在同一個行程呼叫：不為測試開命令列參數
    import contextlib, io
    sys.path.insert(0, str(ROOT / "scripts"))
    # 政策 root 的 vibesec.yaml 缺 mode 也是政策讀不到（#200）；兩種情況 mode 都記 enforce（不採用 --mode 傳進來的 shadow）
    from vibesec_policy import POLICY_UNREADABLE, broken_policy_root, modeless_policy_root
    cwd = os.getcwd()
    for make_root in (broken_policy_root, modeless_policy_root):
        with make_root() as pr, tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d, "out"); out.mkdir()
            (out / "g4-static.sarif").write_text("上一次的結果", encoding="utf-8")
            try:
                os.chdir(d)
                with contextlib.redirect_stdout(io.StringIO()):
                    scan(None, out, policy_root=pr)
            finally:
                os.chdir(cwd)
            g = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
            # 接線（#183）：閘門結果由 GateRun.unreadable 產出 → 靜態控制依序 untested（原因＝政策讀不到）、
            # LLM 審查控制（deferred）維持 pending、tool 列只有一列 error
            import gate_result
            cov = [(c["control_id"], c["state"], (c["reason"] or "").startswith(POLICY_UNREADABLE)) for c in g["coverage"]]
            want = [(c, "untested", True) for c in CONTROLS if c != LLM_CONTROL] + [(LLM_CONTROL, "pending", False)]
            if g["status"] != "incomplete" or not (g["status_reason"] or "").startswith(POLICY_UNREADABLE + "（") \
                    or g["mode"] != "enforce" or (make_root is modeless_policy_root and "mode" not in (g["status_reason"] or "")) \
                    or g["findings_count"] != {"blocking": 0, "advisory": 0} or cov != want \
                    or g["tools"] != [gate_result.tool(TOOL_NAME, "error", version=TOOL_VERSION)] \
                    or (out / "g4-static.sarif").exists() or list(schema.iter_errors(g)):
                fails.append(f"政策讀不到（{make_root.__name__}）→ G4 incomplete、寫明原因、mode 記 enforce、靜態控制 untested、"
                             f"LLM 審查 pending、tool error、不留 SARIF（得到 {g}）")
    # 建表沒開 RLS（#401）：同一個缺陷經 G3（semgrep → supabase-rls-disabled）在 L3 是 blocking，
    # 經 G4（g4_static 的 supabase-table-without-rls）也必須是 blocking，不因回報路徑不同而放行。
    # 期望值寫死 blocking：依賴本 repo 是 L3（與 g6_gate 的 #405 測試相同）
    with tempfile.TemporaryDirectory() as d:
        t, out = pathlib.Path(d, "t"), pathlib.Path(d, "out")
        (t / "supabase/migrations").mkdir(parents=True)
        (t / "supabase/migrations/002_notes.sql").write_text(
            "create table public.notes (id bigint primary key, owner_id uuid not null);\n", encoding="utf-8")
        rc = run("--target", t, "--out", out, cwd=d)
        try:
            sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
            gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            sarif, gate = {"runs": []}, {}
            fails.append(f"建表沒開 RLS：讀不到 g4_static 的輸出（exit {rc}，{type(e).__name__}）")
        tiers = [(r.get("properties") or {}).get("policy_tier") for run_ in sarif["runs"] for r in run_.get("results", [])
                 if r.get("ruleId") == "vibesec.g4.supabase-table-without-rls"]
        if tiers != ["blocking"] or gate.get("findings_count", {}).get("blocking") != 1:
            fails.append(f"L3 下建表沒開 RLS（supabase-table-without-rls）→ blocking 1 筆，與經 G3 回報的等級相同"
                         f"（得到 tier {tiers}、findings_count {gate.get('findings_count')}）")
    trees.close()
    return fails


if __name__ == "__main__":
    sys.exit(main())
