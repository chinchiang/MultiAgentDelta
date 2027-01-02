#!/usr/bin/env python3
"""agent 訊號（agent signal）的偵測樣式：受驗樹中顯示系統含有 agent 或 LLM 的證據。

G4 靜態檢查（scripts/g4_static.py 的 allow-list lint 與 HITL 檢查）、MCP resource indicator 檢查（scripts/g4_mcp.py）
共用這裡的樣式；G0 的交叉核對（#380）也會用到。本模組只放樣式與純函式，不讀檔、不列檔：
掃描範圍與讀檔失敗的處理由各呼叫端負責。

只用標準函式庫：CI 的 G4 靜態步驟在安裝 PyYAML／jsonschema 之前執行（見 g4_mcp.py 檔頭）。

用法：python3 scripts/agent_signals.py selftest
"""
from __future__ import annotations
import pathlib, re, sys

# Agent 工具註冊脈絡（自 g4_static.scan() 原樣搬出，#379）：@tool／@mcp.tool、register_tool、tools=[…]／tools: …、.tool(、tool({
# #575 補上：@function_tool（OpenAI Agents SDK）、registerTool（MCP TypeScript SDK）、
# 工具定義 dict 的 "input_schema"／"inputSchema" 鍵（Anthropic、MCP）與 "type": "function"（OpenAI function calling）
TOOL_CTX = re.compile(r'@(?:\w+\.)?(?:function_)?tool\b|register_?tool|\bmcp\.NewTool\s*\(|\btools\s*[=:]|\.tool\(|\btool\(\s*\{|'
                      r'["\']input_?schema["\']\s*:|["\']type["\']\s*:\s*["\']function["\']', re.I)

# MCP 程式碼或設定的判定範圍與樣式（自 g4_mcp.py 原樣搬出，#379）：mcp SDK 的 import 行、@modelcontextprotocol/ 套件、
# mcpServers 設定鍵。樣式刻意只認 import 行與設定鍵這類結構：本檔的 regex 原文不會讓本 repo 命中自己。
MCP_EXTS = (".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".yaml", ".yml", ".toml")
# 註冊 Agent 工具的程式碼（g4_static 的 allow-list 與 HITL 檢查）：至少涵蓋 MCP_EXTS 的程式碼副檔名（#602）。
# 以前只掃 .py／.ts／.js：在 agent.mjs、agent.tsx 註冊的高危工具沒有發現也沒有 agent 訊號，控制記 pass。
AGENT_CODE_EXTS = (".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".go")
MCP_SKIP = (".git/", "node_modules/", ".github/", "evals/cases/", "_trusted/", "reports/")
MCP_CTX = re.compile(r'^[ \t]*(?:from|import)\s+(?:fast)?mcp\b|["\']@modelcontextprotocol/|["\']mcpServers["\']\s*:|^[ \t]*mcpServers\s*:', re.M)
TRUSTED_DIR = "_trusted"
# G4 靜態檢查（g4_static、g4_mcp）的略過清單：MCP_SKIP 去掉 _trusted/。_trusted/ 只在 is_trusted_copy 成立時略過（#327）
G4_SKIP = tuple(s for s in MCP_SKIP if s != TRUSTED_DIR + "/")


def is_trusted_copy(root) -> bool:
    """root（受驗樹根目錄）下的 _trusted 是不是本模組所在的受信任樹本身（CI 的 vibesec-trusted 取出的 default branch 副本）。
    只有這時 G4 靜態檢查才略過 _trusted/（#327）：判斷不看環境變數也不只看目錄名，受驗樹自己建的 _trusted/、
    子目錄裡的 _trusted/ 都照常掃描，不能當藏身處。"""
    try:
        return (pathlib.Path(root) / TRUSTED_DIR).resolve() == pathlib.Path(__file__).resolve().parent.parent
    except (OSError, RuntimeError):
        return False


_QUOTES = "\"'`"


def _line(body: str, pos: int) -> int:
    return body.count("\n", 0, pos) + 1


def _blank_strings(body: str) -> str:
    """字串常值的內容與 #、// 行註解換成空白（長度與換行不變）：括號配對時不被字串或註解裡的括號誤導。"""
    out, i, n = list(body), 0, len(body)
    while i < n:
        ch = body[i]
        if ch in _QUOTES:
            j = i + 1
            while j < n and body[j] != ch and body[j] != "\n":
                j += 2 if body[j] == "\\" else 1
            for k in range(i + 1, min(j, n)):
                out[k] = " "
            i = j + 1
        elif ch == "#" or body.startswith("//", i):
            j = body.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def _close(blank: str, start: int) -> int:
    """blank[start] 是開括號 → 配對的閉括號位置；配不到 → -1。"""
    pair = {"[": "]", "{": "}", "(": ")"}
    stack = []
    for i in range(start, len(blank)):
        ch = blank[i]
        if ch in pair:
            stack.append(pair[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return i
    return -1


def _open_brace(blank: str, pos: int) -> int:
    """包住 pos 的最內層 { 的位置；沒有 → -1。"""
    depth = 0
    for i in range(pos - 1, -1, -1):
        if blank[i] == "}":
            depth += 1
        elif blank[i] == "{":
            if depth == 0:
                return i
            depth -= 1
    return -1


_LIST_OPEN = re.compile(r'\btools\s*[=:]\s*\[')
_NAME_VALUE = re.compile(r'["\']?\bname["\']?\s*:\s*["\']([\w-]+)["\']')
_QUOTED_NAME = re.compile(r'["\']name["\']\s*:\s*["\']([\w-]+)["\']')
_SCHEMA_KEY = re.compile(r'["\'](?:input_schema|inputSchema|parameters)["\']\s*:|["\']type["\']\s*:\s*["\']function["\']')
_FUNCTION_VALUE = re.compile(r'["\']function["\']\s*:\s*$')


def _multiline_lists(body: str, blank: str) -> list[tuple[str, int]]:
    """跨行的 tools=[…]／tools: […]（#575）：清單頂層的識別字（a.b 取最後一段）與整項就是字串的項目，
    加上清單內 dict 的 name 鍵。dict 的其他字串（description 等）不算名稱。單行清單由 tool_names 的逐行樣式處理。"""
    out = []
    for m in _LIST_OPEN.finditer(blank):
        start, end = m.end() - 1, _close(blank, m.end() - 1)
        if end < 0 or "\n" not in blank[start:end]:
            continue
        depth, i = 0, start + 1
        while i < end:
            ch = blank[i]
            if ch in "[{(":
                depth += 1
            elif ch in "]})":
                depth -= 1
            elif depth == 0 and ch in _QUOTES:
                j = blank.find(ch, i + 1)
                item = body[i + 1:j] if j > 0 else ""
                before, after = blank[start + 1:i].rstrip()[-1:], blank[j + 1:end].lstrip()[:1]
                if re.fullmatch(r'[\w-]+', item) and before in ("", ",") and after in ("", ","):
                    out.append((item, _line(body, i)))
                i = j if j > 0 else i
            elif depth == 0 and (ch.isalpha() or ch == "_"):
                j = i
                while j < end and (blank[j].isalnum() or blank[j] in "_."):
                    j += 1
                out.append((blank[i:j].rstrip(".").rsplit(".", 1)[-1], _line(body, i)))
                i = j - 1
            i += 1
        out += [(n.group(1), _line(body, start + 1 + n.start())) for n in _NAME_VALUE.finditer(body[start + 1:end])]
    return out


def _tool_dicts(body: str, blank: str) -> list[tuple[str, int]]:
    """帶引號鍵的工具定義 dict（#575）："name": "x" 所在的物件另有 "input_schema"／"inputSchema"／"parameters" 鍵
    （Anthropic、MCP、OpenAI Responses）或 "type": "function"，或它本身是 "function": {…} 的值（OpenAI function calling）。
    一般 JSON 的 "name"（package.json、設定檔）沒有這些鍵，不算工具。"""
    out = []
    for m in _QUOTED_NAME.finditer(body):
        start = _open_brace(blank, m.start())
        end = _close(blank, start) if start >= 0 else -1
        if end < 0:
            continue
        # 只看這個物件自己的鍵：巢狀物件的內容先拿掉（JSON Schema 的 properties 裡也可能有 "parameters"、"type"）
        own, depth = [], 0
        for i in range(start + 1, end):
            if blank[i] in "{[(":
                depth += 1
            elif blank[i] in "}])":
                depth -= 1
            elif depth == 0:
                own.append(body[i])
                continue
            own.append(" ")
        if _SCHEMA_KEY.search("".join(own)) or _FUNCTION_VALUE.search(body[max(0, start - 200):start].rstrip()):
            out.append((m.group(1), _line(body, m.start())))
    return out


_GO_LITERAL = re.compile(r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|`[^`]*(?:`|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""")
_GO_CALL = r"\b(?:mcp\.NewTool|RegisterTool)\s*\("
_GO_REGISTRATION = re.compile(_GO_CALL + r"\s*\Z")
# Go 的同名函式與方法宣告本身並未向 Agent 註冊工具。
_GO_DECLARATION = re.compile(r"\bfunc\s*(?:\([^()]*\)\s*)?(RegisterTool)\s*\(")
_GO_CALLS = re.compile(_GO_CALL + r'\s*(?:"([\w-]+)"\s*(?=[,)]))?')


def go_code(body: str, *, keep_names: bool = True) -> str:
    """註解與字串不算工具註冊或人工核准；只在註冊呼叫保留名稱，行號不變。"""
    parts = []
    end = 0
    awaiting_name = False
    for token in _GO_LITERAL.finditer(body):
        code = body[end:token.start()]
        parts.append(code)
        text = token.group()
        if code.strip():
            awaiting_name = bool(_GO_REGISTRATION.search(code))
        if keep_names and awaiting_name and re.fullmatch(r'["`][\w-]+["`]', text):
            parts.append('"' + text[1:-1] + '"')
        else:
            parts.append(re.sub(r"[^\n]", " ", text))
        if not text.startswith("/"):
            awaiting_name = False
        end = token.end()
    return "".join(parts) + body[end:]


def go_registrations(body: str) -> list[tuple[str | None, int]]:
    """每次呼叫獨立判定。名稱必須是完整的第一個引數，不能把串接運算式的前綴當作名稱。"""
    code = go_code(body)
    declarations = {m.start(1) for m in _GO_DECLARATION.finditer(code)}
    return [(m[1], _line(code, m.start(1) if m[1] else m.start()))
            for m in _GO_CALLS.finditer(code) if m.start() not in declarations]


def tool_names(body: str) -> list[tuple[str, int]]:
    """(名稱, 行號)：@tool／@mcp.tool／@function_tool 下一個 def、tools=[…]／tools: […] 清單（單行或跨行）、YAML tools: 區塊條目、
    register_tool("x")／server.tool("x")／server.registerTool("x")、tool({name: "x"})、tools: { x: tool({…}) }（Vercel AI SDK）、
    Tool(name="x")／StructuredTool.from_function(name="x")（LangChain）、帶引號鍵的工具定義 dict（Anthropic 的
    {"name": "x", "input_schema": …}、OpenAI function calling 的 {"type": "function", "function": {"name": "x"}}）。"""
    out = []
    lines = body.splitlines()
    for i, ln in enumerate(lines, 1):
        if re.search(r'@(?:\w+\.)?(?:function_)?tool\b', ln):
            for j in range(i, min(i + 4, len(lines))):
                m = re.match(r'\s*(?:async\s+)?def\s+(\w+)', lines[j])
                if m: out.append((m.group(1), j + 1)); break
        for m in re.finditer(r'\btools\s*[=:]\s*\[([^\]]*)\]', ln):
            out += [(n, i) for n in re.findall(r'[A-Za-z_][\w-]*', m.group(1))]
        for m in re.finditer(r'\bname\s*:\s*["\']([\w-]+)["\']', ln):
            out.append((m.group(1), i))
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*:\s*tool\(', ln):
            out.append((m.group(1), i))
        for m in re.finditer(r'(?:\bTool|from_function)\([^)]*?\bname\s*=\s*["\']([\w-]+)', ln):
            out.append((m.group(1), i))
        if re.match(r'\s*tools\s*:\s*$', ln):          # YAML 區塊清單：tools:\n  - refund_payment
            for j in range(i, len(lines)):
                m = re.match(r'\s*-\s*(?:name\s*:\s*)?["\']?([A-Za-z_][\w-]*)', lines[j])
                if not m: break
                out.append((m.group(1), j + 1))
    # 第一個引數可以換行：server.registerTool(\n  "x", …)
    for m in re.finditer(r'(?:register_tool|registerTool|\bRegisterTool|\bmcp\.NewTool|\.tool)\s*\(\s*["\']([\w-]+)', body):
        out.append((m.group(1), _line(body, m.start(1))))
    blank = _blank_strings(body)
    out += _multiline_lists(body, blank) + _tool_dicts(body, blank)
    seen = set()   # 同一個名稱在同一行只記一次（多條樣式會重疊），依行號排序、同一行保持樣式的先後
    out = [x for x in out if not (x in seen or seen.add(x))]
    return sorted(out, key=lambda x: x[1])


def selftest() -> list[str]:
    # fixture 刻意不用高危或高影響的工具名稱（g4_static 的 DANGEROUS／HI_TOOL），mcpServers 鍵與 MCP 套件前綴也在執行時才組出來：
    # G4 會掃本 repo，本檔的原文不得讓本 repo 命中自己（同 g4_mcp.py 的做法）
    fails, servers, sdk = [], "mcp" + "Servers", "@" + "modelcontextprotocol/"
    cases = [
        ("Go 巢狀註冊", 'srv.AddTool(mcp.NewTool(\n "lookup_order", opts), handler)', [("lookup_order", 2)]),
        ("Go 直接註冊", 'srv.RegisterTool("search_docs", handler)', [("search_docs", 1)]),
        ("不把其他工廠當成註冊", 'factory.NewTool("paint")', []),
        ("@tool 下一個 def", "from x import tool\n@tool\ndef search_docs(query):\n    pass\n", [("search_docs", 3)]),
        ("@mcp.tool() 與 async def", "@mcp.tool()\nasync def get_weather(city):\n    ...\n", [("get_weather", 2)]),
        ("tools=[…] 清單", "agent = Agent(tools=[search, summarize])\n", [("search", 1), ("summarize", 1)]),
        ("行內 tools: […] 清單", "tools: [search, summarize]\n", [("search", 1), ("summarize", 1)]),
        ("YAML tools: 區塊", "tools:\n  - list_files\n  - name: read_note\nother: 1\n",
         [("list_files", 2), ("read_note", 3)]),
        ("register_tool 與 server.tool", 'register_tool("geo-lookup")\nserver.tool("lookup", fn)\n',
         [("geo-lookup", 1), ("lookup", 2)]),
        ("tool({name: …})（Vercel AI SDK）", 'const t = tool({ name: "fetch_page" })\n', [("fetch_page", 1)]),
        ("tools: { x: tool({…}) }", "const tools = { translate: tool({ execute }) }\n", [("translate", 1)]),
        ("LangChain Tool(name=…)", 'Tool(name="calc", func=f)\nStructuredTool.from_function(name="echo")\n',
         [("calc", 1), ("echo", 2)]),
        ("沒有工具註冊", "def helper():\n    return 'tools are nice'\n", []),
        # #575：四種主流寫法
        ("@function_tool 下一個 def（OpenAI Agents SDK）", "@function_tool\ndef get_order(order_id):\n    ...\n", [("get_order", 2)]),
        ("跨行的 tools=[…]", "agent = Agent(\n    tools=[\n        search,  # 註解裡的 skipped 不算\n        pkg.summarize,\n        WebSearchTool(),\n    ],\n)\n",
         [("search", 3), ("summarize", 4), ("WebSearchTool", 5)]),
        ("跨行清單的字串項目", 'tools: [\n  "list_files",\n  "read_note"\n]\n', [("list_files", 2), ("read_note", 3)]),
        ("帶引號的 tools 鍵不是清單脈絡（閘門結果 JSON 的 tools 欄也長這樣）", '{"tools": [\n  {"name": "scanner", "state": "ran"}\n]}\n', []),
        ("Anthropic 的工具定義 dict", 'TOOLS = [\n  {\n    "name": "get_order",\n    "description": "Fetch an order",\n'
                                       '    "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}},\n  },\n]\n',
         [("get_order", 3)]),
        ("不在清單裡的工具定義 dict", 'ORDER_TOOL = {"name": "get_order", "input_schema": {"type": "object"}}\n', [("get_order", 1)]),
        ("OpenAI function calling", 'tools = [\n  {\n    "type": "function",\n    "function": {\n      "name": "get_order",\n'
                                    '      "description": "Fetch; never cancel",\n      "parameters": {"type": "object"},\n    },\n  }\n]\n',
         [("get_order", 5)]),
        ("function 的值沒有 parameters 也算", 'SPEC = {"type": "function", "function": {"name": "get_order"}}\n', [("get_order", 1)]),
        ("server.registerTool（MCP TypeScript）", 'server.registerTool("get_order", {}, handler);\n', [("get_order", 1)]),
        ("registerTool 的名稱換行", 'server.registerTool(\n  "get_order",\n  {},\n  handler\n);\n', [("get_order", 2)]),
        ("一般 JSON 的 name 不是工具", '{"name": "my-package", "version": "1.0.0", "scripts": {"build": "tsc"}}\n', []),
        ("巢狀物件有 parameters 不讓外層變成工具", 'ROW = {"name": "report", "meta": {"parameters": {"a": 1}}}\n', []),
    ]
    for label, body, want in cases:
        got = tool_names(body)
        if got != want:
            fails.append(f"tool_names「{label}」應得 {want}，得到 {got}")
    for label, body, want in [
            ("Go MCP", 'mcp.NewTool("lookup")', True),
            ("@tool", "@tool\ndef f(): pass\n", True), ("@mcp.tool", "@mcp.tool()\ndef f(): pass\n", True),
            ("register_tool", "register_tool('x')\n", True), ("tools=", "Agent(tools=[a])\n", True),
            ("tools:", "tools:\n  - a\n", True), (".tool(", "server.tool('x', f)\n", True),
            ("tool({", "tool({ name: 'x' })\n", True),
            ("@function_tool", "@function_tool\ndef f(): pass\n", True), ("registerTool", "server.registerTool('x', {}, f)\n", True),
            ('帶引號的 "tools" 鍵不算', '{"tools": ["a"]}\n', False), ("input_schema 鍵", 'T = {"name": "x", "input_schema": {}}\n', True),
            ("type: function", 'T = {"type": "function", "function": {"name": "x"}}\n', True),
            ("JSON Schema 的 type: object 不是工具註冊", '{"type": "object", "title": "x"}\n', False),
            ("散文裡的 tools", "We use many tools in this project.\n", False),
            ("toolbox 不是工具註冊", "toolbox = load()\n", False)]:
        if bool(TOOL_CTX.search(body)) != want:
            fails.append(f"TOOL_CTX「{label}」應為 {want}")
    for label, body, want in [
            ("from mcp import", "from mcp.server.fastmcp import FastMCP\n", True),
            ("import fastmcp", "import fastmcp\n", True),
            ("modelcontextprotocol 的 npm 套件", 'import { Server } from "' + sdk + 'sdk/server";\n', True),
            ("JSON 的 mcpServers", '{"' + servers + '": {"x": {}}}\n', True),
            ("YAML 的 mcpServers", servers + ":\n  x: {}\n", True),
            ("散文提到 mcp", "This project talks about mcp servers.\n", False),
            ("mcp 開頭的其他模組", "import mcpkit\n", False)]:
        if bool(MCP_CTX.search(body)) != want:
            fails.append(f"MCP_CTX「{label}」應為 {want}")
    # G4 會掃本 repo：本檔的原文不得被當成 MCP 檔案，也不得抽出 g4_static 的高危工具名稱（L3 下為 blocking）
    own = pathlib.Path(__file__).read_text(encoding="utf-8")
    if MCP_CTX.search(own):
        fails.append("本檔原文不得命中 MCP_CTX（fixture 的 mcpServers 鍵、MCP 套件前綴要在執行時組出來）")
    danger = [n for n, _ in tool_names(own) if n.lower() in ("delete" + "_user", "execute" + "_sql", "drop" + "_table")]
    if danger:
        fails.append(f"本檔原文不得抽出高危工具名稱（得到 {danger}）")
    if ".json" not in MCP_EXTS or ".py" not in MCP_EXTS or "evals/cases/" not in MCP_SKIP or "_trusted/" not in MCP_SKIP:
        fails.append(f"MCP_EXTS／MCP_SKIP 應涵蓋 .py、.json 與 evals/cases/、_trusted/（得到 {MCP_EXTS}、{MCP_SKIP}）")
    return fails


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    print(__doc__)
    return 4


if __name__ == "__main__":
    sys.exit(main())
