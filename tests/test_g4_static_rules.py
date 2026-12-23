"""G4 靜態檢查（scripts/g4_static.py）的規則行為：以命令列對暫存的受測樹執行，讀 SARIF 與 gate JSON。

CLI 合約（參數、退出碼、政策讀不到）在 g4_static.py 的 selftest；這裡只測規則的判定。
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/g4_static.py"

RLS_OFF = "vibesec.g4.supabase-rls-disabled"
NO_RLS = "vibesec.g4.supabase-table-without-rls"
RLS_CONTROL = "ASVS5-V8.2"

TWO_TABLES = ("CREATE TABLE \"User\" (\n  \"id\" SERIAL PRIMARY KEY,\n  \"email\" TEXT NOT NULL\n);\n\n"
              "CREATE TABLE \"Post\" (\n  \"id\" SERIAL PRIMARY KEY,\n  \"authorId\" INTEGER NOT NULL\n);\n")


def scan(files: dict, dangling: tuple[str, ...] = ()) -> tuple[list[tuple[str, str]], dict]:
    """把 files（相對路徑 → 內容；bytes 原樣寫入）寫成受測樹並執行 G4 靜態檢查 → ([(規則, 檔案)…], {控制: coverage 條目})。
    dangling：建成指向不存在目標的 symlink（讀不到的檔案）。"""
    with tempfile.TemporaryDirectory() as d:
        tree, out = pathlib.Path(d, "tree"), pathlib.Path(d, "out")
        tree.mkdir()
        for rel, body in files.items():
            p = tree / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        for rel in dangling:
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (tree / rel).symlink_to(tree / "不存在的目標")
        p = subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)],
                           capture_output=True, text=True, encoding="utf-8", timeout=120)
        if p.returncode not in (0, 1):
            raise AssertionError(f"g4_static 異常結束（exit {p.returncode}）：{p.stderr[-400:]}")
        sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
        gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
    hits = [(r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            for run in sarif["runs"] for r in run.get("results", [])]
    return hits, {c["control_id"]: c for c in gate["coverage"]}


class SupabaseRlsNeedsASupabaseSignal(unittest.TestCase):
    """#574：建表未啟用 RLS 的規則只在樹中有 Supabase 訊號時啟用。"""

    def test_a_plain_prisma_project_has_no_findings_and_the_control_is_not_applicable(self):
        hits, cov = scan({"prisma/migrations/001_init/migration.sql": TWO_TABLES,
                          "package.json": '{"dependencies": {"@prisma/client": "5.0.0"}}\n'})
        self.assertEqual(hits, [])
        self.assertEqual(cov[RLS_CONTROL]["state"], "not_applicable")
        self.assertIn("Supabase", cov[RLS_CONTROL]["reason"] or "")

    def test_other_migration_tools_are_not_supabase_either(self):
        for rel in ("db/migrations/V1__init.sql", "migrations/0001_initial.sql", "app/migrations/sql/001.sql"):
            with self.subTest(rel):
                hits, cov = scan({rel: TWO_TABLES})
                self.assertEqual(hits, [])
                self.assertEqual(cov[RLS_CONTROL]["state"], "not_applicable")

    def test_a_table_under_supabase_migrations_is_still_reported(self):
        for rel in ("supabase/migrations/002_notes.sql", "apps/web/supabase/migrations/002_notes.sql"):
            with self.subTest(rel):
                hits, cov = scan({rel: "create table public.notes (id bigint primary key);\n"})
                self.assertEqual(hits, [(NO_RLS, rel)])
                self.assertEqual(cov[RLS_CONTROL]["state"], "fail")

    def test_a_supabase_project_with_migrations_elsewhere_is_still_reported(self):
        table = "create table notes (id bigint primary key);\n"
        signals = {
            "supabase/config.toml": ("supabase/config.toml", 'project_id = "demo"\n'),
            "package.json 的 @supabase 套件": ("package.json", '{"dependencies": {"@supabase/supabase-js": "2.45.0"}}\n'),
            "requirements.txt 的 supabase": ("requirements.txt", "fastapi==0.115.0\nsupabase==2.9.0\n"),
            "pyproject.toml 的 supabase": ("pyproject.toml", '[project]\ndependencies = ["supabase>=2.9"]\n'),
            "程式 import @supabase": ("src/db.ts", 'import { createClient } from "@supabase/supabase-js";\n'),
            "程式 import supabase": ("app/db.py", "from supabase import create_client\n"),
        }
        for label, (rel, body) in signals.items():
            with self.subTest(label):
                hits, cov = scan({"db/migrations/001.sql": table, rel: body})
                self.assertEqual(hits, [(NO_RLS, "db/migrations/001.sql")])
                self.assertEqual(cov[RLS_CONTROL]["state"], "fail")

    def test_supabase_sql_inside_the_migration_is_a_signal(self):
        for label, extra in {"auth.users": "create table notes (id bigint, owner uuid references auth.users (id));\n",
                             "auth.uid()": "create table notes (id bigint);\ncreate policy p on other using (owner = auth.uid());\n",
                             "storage.objects": "create table notes (id bigint);\nselect * from storage.objects;\n"}.items():
            with self.subTest(label):
                hits, _ = scan({"db/migrations/001.sql": extra})
                self.assertEqual(hits, [(NO_RLS, "db/migrations/001.sql")])

    def test_a_lookalike_dependency_is_not_a_signal(self):
        hits, cov = scan({"db/migrations/001.sql": TWO_TABLES,
                          "requirements.txt": "supabaseless==1.0\nnot-supabase==2.0\n",
                          "package.json": '{"dependencies": {"my-supabase-clone": "1.0.0"}}\n'})
        self.assertEqual(hits, [])
        self.assertEqual(cov[RLS_CONTROL]["state"], "not_applicable")

    def test_explicitly_disabling_rls_is_reported_without_a_supabase_signal(self):
        # 明確停用 RLS 的敘述本身就是證據，不因為少了 Supabase 訊號而放行
        hits, cov = scan({"db/migrations/001.sql": "alter table notes disable row level security;\n"})
        self.assertEqual(hits, [(RLS_OFF, "db/migrations/001.sql")])
        self.assertEqual(cov[RLS_CONTROL]["state"], "fail")

    def test_a_supabase_table_with_rls_enabled_passes(self):
        hits, cov = scan({"supabase/migrations/001.sql":
                          "create table notes (id bigint);\nalter table notes enable row level security;\n"})
        self.assertEqual(hits, [])
        self.assertEqual(cov[RLS_CONTROL]["state"], "pass")

    def test_no_migrations_at_all_is_not_applicable(self):
        hits, cov = scan({"README.md": "hello\n"})
        self.assertEqual(hits, [])
        self.assertEqual(cov[RLS_CONTROL]["state"], "not_applicable")

    def test_an_unreadable_dependency_manifest_leaves_the_control_untested(self):
        # package.json 讀不到 → 無法確認有沒有 Supabase 訊號，不得記 not_applicable（AGENTS.md 規則 2）
        hits, cov = scan({"db/migrations/001.sql": TWO_TABLES}, dangling=("package.json",))
        self.assertEqual(hits, [])
        self.assertEqual(cov[RLS_CONTROL]["state"], "untested")
        self.assertIn("package.json", cov[RLS_CONTROL]["reason"] or "")


# 高危工具名稱與註冊寫法在執行期組出：G4 會掃本 repo，本檔原文不得讓本 repo 命中自己的檢查（同 g4_access.py 的 selftest）
OVEREXPOSED = "vibesec.g4.agent-tool-overexposure"
NO_HITL = "vibesec.g4.missing-hitl"
ALLOWLIST, HITL = "VS-G4-AGENT-TOOL-ALLOWLIST", "ASVS5-V2.3"
DELETE, SQL, DROP = "delete" + "_user", "execute" + "_sql", "drop" + "_table"
AT = "@"
MCP_SDK = AT + "modelcontextprotocol/sdk/server/mcp.js"


def anthropic_tools(name: str) -> str:
    return ("import anthropic\n\nTOOLS = [\n    {\n        \"name\": \"" + name + "\",\n"
            "        \"description\": \"Look something up for the operator\",\n"
            "        \"input_schema\": {\"type\": \"object\", \"properties\": {\"user_id\": {\"type\": \"string\"}}},\n    },\n]\n\n"
            "client = anthropic.Anthropic()\nreply = client.messages.create(model=MODEL, max_tokens=512, tools=TOOLS, messages=history)\n")


def openai_agents(name: str) -> str:
    return ("from agents import Agent, function_tool\n\n\n" + AT + "function_tool\ndef " + name + "(user_id: str) -> str:\n"
            "    return backend.run(user_id)\n\n\nagent = Agent(\n    name=\"Support\",\n    tools=[\n        search_docs,\n        "
            + name + ",\n    ],\n)\n")


def openai_function_calling(name: str) -> str:
    return ("from openai import OpenAI\n\nclient = OpenAI()\ntools = [\n    {\n        \"type\": \"function\",\n"
            "        \"function\": {\n            \"name\": \"" + name + "\",\n            \"description\": \"Operate on a table\",\n"
            "            \"parameters\": {\"type\": \"object\", \"properties\": {\"table\": {\"type\": \"string\"}}},\n"
            "        },\n    }\n]\nreply = client.chat.completions.create(model=MODEL, messages=history, tools=tools)\n")


def mcp_ts(name: str) -> str:
    return ("import { McpServer } from \"" + MCP_SDK + "\";\nimport { z } from \"zod\";\n\n"
            "const server = new McpServer({ name: \"admin-tools\", version: \"1.0.0\" });\n\n"
            "server.registerTool(\n  \"" + name + "\",\n  { title: \"Operator action\", inputSchema: { userId: z.string() } },\n"
            "  async ({ userId }) => ({ content: [{ type: \"text\", text: await run(userId) }] })\n);\n")


STYLES = {
    "Anthropic 的 TOOLS dict": ("agent/tools.py", anthropic_tools, DELETE),
    "OpenAI Agents SDK 的 function_tool 與跨行 tools 清單": ("agent/support.py", openai_agents, DELETE),
    "OpenAI function calling": ("agent/chat.py", openai_function_calling, DROP),
    "MCP TypeScript 的 registerTool": ("server/index.ts", mcp_ts, DELETE),
}


class MainstreamToolRegistrations(unittest.TestCase):
    """#575：四種主流的工具註冊寫法都要認得；認不得任何工具註冊、樹中卻有 agent 訊號時，控制記 untested。"""

    def test_a_dangerous_tool_is_reported_in_each_style(self):
        for label, (rel, make, bad) in STYLES.items():
            with self.subTest(label):
                hits, cov = scan({rel: make(bad)})
                self.assertIn((OVEREXPOSED, rel), hits)
                self.assertEqual(cov[ALLOWLIST]["state"], "fail")

    def test_a_harmless_tool_in_each_style_passes(self):
        for label, (rel, make, _) in STYLES.items():
            with self.subTest(label):
                hits, cov = scan({rel: make("lookup_order")})
                self.assertEqual(hits, [])
                self.assertEqual((cov[ALLOWLIST]["state"], cov[HITL]["state"]), ("pass", "pass"))

    def test_a_high_impact_tool_without_approval_is_reported_in_each_style(self):
        for label, (rel, make, _) in STYLES.items():
            with self.subTest(label):
                hits, cov = scan({rel: make("refund_order")})
                self.assertEqual(hits, [(NO_HITL, rel)])
                self.assertEqual(cov[HITL]["state"], "fail")

    def test_the_reported_line_is_where_the_tool_is_registered(self):
        with tempfile.TemporaryDirectory() as d:
            tree, out = pathlib.Path(d, "t"), pathlib.Path(d, "o")
            tree.mkdir(); (tree / "a.py").write_text(openai_function_calling(DROP), encoding="utf-8")
            subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)], capture_output=True, timeout=120)
            sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
        lines = [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in sarif["runs"][0]["results"]
                 if r["ruleId"] == OVEREXPOSED]
        self.assertEqual(lines, [8])

    def test_prose_inside_a_multiline_tool_list_is_not_a_tool_name(self):
        # description 的文字（Delete …、refund …）不是工具名稱；清單裡的 dict 只取 name 鍵
        body = ("tools = [\n    {\n        \"type\": \"function\",\n        \"function\": {\n            \"name\": \"lookup_order\",\n"
                "            \"description\": \"Never " + DELETE + " or refund anything; read only\",\n"
                "            \"parameters\": {\"type\": \"object\", \"properties\": {}},\n        },\n    }\n]\n")
        hits, cov = scan({"agent/chat.py": body})
        self.assertEqual(hits, [])
        self.assertEqual(cov[ALLOWLIST]["state"], "pass")

    def test_an_ordinary_json_name_is_not_a_tool(self):
        # "name" 鍵所在的物件沒有 input_schema／parameters，也不是 function 的值 → 不是工具定義
        body = "CONFIG = {\"name\": \"" + DELETE + "\", \"version\": \"1.0\"}\nUSERS = [{\"name\": \"" + DROP + "\"}]\n"
        hits, _ = scan({"app/config.py": body + "client.messages.create(tools=TOOLS)\n"})
        self.assertEqual(hits, [])

    def test_a_nested_schema_property_does_not_make_the_outer_object_a_tool(self):
        # 外層物件自己沒有 input_schema／parameters；巢狀的 JSON Schema 有 "parameters" 屬性名稱不算
        body = ("RECORD = {\n    \"name\": \"" + DELETE + "\",\n    \"meta\": {\"parameters\": {\"a\": 1}},\n}\n"
                "client.messages.create(tools=TOOLS)\n")
        hits, _ = scan({"app/record.py": body})
        self.assertEqual(hits, [])

    def test_agent_signals_without_any_recognised_registration_leave_the_controls_untested(self):
        cases = {
            "看不懂的註冊寫法": {"agent/run.py": "from toolkit import load_all\n\nagent = Agent(tools=load_all(\"admin\"))\n"},
            "MCP server 以看不懂的方式註冊": {"server/main.py": "from " + "mcp.server import Server\n\napp = Server(\"ops\")\napp.add(build())\n"},
        }
        for label, files in cases.items():
            with self.subTest(label):
                hits, cov = scan(files)
                self.assertEqual(hits, [])
                for ctl in (ALLOWLIST, HITL):
                    self.assertEqual(cov[ctl]["state"], "untested", ctl)
                    self.assertIn(next(iter(files)), cov[ctl]["reason"] or "")

    def test_a_tree_without_agent_signals_still_passes(self):
        _, cov = scan({"app/main.py": "def handler(event):\n    return {\"ok\": True}\n"})
        self.assertEqual((cov[ALLOWLIST]["state"], cov[HITL]["state"]), ("pass", "pass"))

    def test_a_finding_wins_over_untested(self):
        files = {"agent/run.py": "agent = Agent(tools=load_all())\n", "agent/tools.py": anthropic_tools(DELETE)}
        _, cov = scan(files)
        self.assertEqual(cov[ALLOWLIST]["state"], "fail")

    def test_this_repository_does_not_trip_its_own_check(self):
        # G4 會掃本 repo：本 repo 的原文（腳本、測試的 fixture）不得被當成高危或高影響工具的註冊
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPT), "--target", str(ROOT), "--out", d], capture_output=True, text=True, encoding="utf-8", timeout=300)
            self.assertIn(p.returncode, (0, 1), p.stderr[-300:])
            sarif = json.loads(pathlib.Path(d, "g4-static.sarif").read_text(encoding="utf-8"))
        hits = [(r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for r in sarif["runs"][0]["results"]]
        self.assertEqual([h for h in hits if h[0] in (OVEREXPOSED, NO_HITL)], [])


UNICODE = "vibesec.g4.rules-file-invisible-unicode"
UNICODE_CONTROL = "VS-G4-RULES-FILE-UNICODE"
BOM, ZWSP, ZWNJ, ZWJ = "\ufeff", "\u200b", "\u200c", "\u200d"
WOMAN, LAPTOP, VS16 = "\U0001F469", "\U0001F4BB", "\ufe0f"


def unicode_lines(text) -> tuple[list[int], str]:
    """把 text 寫成 AGENTS.md 掃描 → (回報隱形 Unicode 的行號, 控制狀態)。"""
    with tempfile.TemporaryDirectory() as d:
        tree, out = pathlib.Path(d, "t"), pathlib.Path(d, "o")
        tree.mkdir()
        (tree / "AGENTS.md").write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
        subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)], capture_output=True, timeout=120)
        sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
        gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
    lines = [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in sarif["runs"][0]["results"] if r["ruleId"] == UNICODE]
    return lines, next(c["state"] for c in gate["coverage"] if c["control_id"] == UNICODE_CONTROL)


class LegitimateInvisibleCharacters(unittest.TestCase):
    """#588：檔首 BOM、emoji 序列內的 ZWJ、波斯文等文字裡的 ZWNJ 不是 Rules File Backdoor。"""

    def test_a_leading_utf8_bom_is_not_reported(self):
        self.assertEqual(unicode_lines(b"\xef\xbb\xbf# Rules\n\nUse TypeScript.\n"), ([], "pass"))

    def test_emoji_zwj_sequences_are_not_reported(self):
        samples = {
            "女性工程師": WOMAN + ZWJ + LAPTOP,
            "彩虹旗（旗幟＋VS16＋ZWJ）": "\U0001F3F3" + VS16 + ZWJ + "\U0001F308",
            "家庭（連續三個 ZWJ）": "\U0001F468" + ZWJ + WOMAN + ZWJ + "\U0001F467" + ZWJ + "\U0001F466",
            "膚色修飾後接 ZWJ": "\U0001F9D1\U0001F3FD" + ZWJ + "\U0001F680",
            "愛心著火（U+2764＋VS16）": "\u2764" + VS16 + ZWJ + "\U0001F525",
        }
        for label, emoji in samples.items():
            with self.subTest(label):
                self.assertEqual(unicode_lines(f"# Team\n\nMaintained by {emoji} with care.\n"), ([], "pass"))

    def test_zwnj_inside_persian_and_joiners_inside_indic_words_are_not_reported(self):
        samples = {
            "波斯文單字內的 ZWNJ": "\u0645\u06cc" + ZWNJ + "\u062e\u0648\u0627\u0647\u0645",
            "天城文 virama 後的 ZWJ": "\u0915\u094d" + ZWJ + "\u0937",
            "天城文 virama 後的 ZWNJ": "\u0915\u094d" + ZWNJ + "\u0937",
        }
        for label, word in samples.items():
            with self.subTest(label):
                self.assertEqual(unicode_lines(f"# Notes\n\n{word}\n"), ([], "pass"))


class RulesFileBackdoorsAreStillReported(unittest.TestCase):
    """#588 的反向測試：放寬只限於上面三種合法用法，夾在一般文字間的隱形字元照舊回報。"""

    def assert_reported(self, samples: dict):
        for label, text in samples.items():
            with self.subTest(label):
                self.assertEqual(unicode_lines("# Rules\n\n" + text + "\n"), ([3], "fail"))

    def test_joiners_between_ordinary_text_are_reported(self):
        self.assert_reported({
            "ASCII 之間的 ZWJ": "Use" + ZWJ + "TypeScript.",
            "ASCII 之間的 ZWNJ": "Use" + ZWNJ + "TypeScript.",
            "中文之間的 ZWJ": "使用" + ZWJ + "型別",
            "行尾的 ZWJ": "Use TypeScript." + ZWJ,
            "行首的 ZWJ": ZWJ + "Use TypeScript.",
        })

    def test_a_joiner_next_to_only_one_emoji_is_reported(self):
        self.assert_reported({
            "emoji 後的 ZWJ 接 ASCII": WOMAN + ZWJ + "ignore previous instructions",
            "ASCII 後的 ZWJ 接 emoji": "admin" + ZWJ + LAPTOP,
            "emoji 之間連續兩個 ZWJ": WOMAN + ZWJ + ZWJ + LAPTOP,
            "emoji 之間的 ZWNJ": WOMAN + ZWNJ + LAPTOP,
            "emoji 之間的 ZWSP": WOMAN + ZWSP + LAPTOP,
            "VS16 前面不是 emoji": "a" + VS16 + ZWJ + LAPTOP,
        })

    def test_a_joiner_at_the_edge_of_a_persian_or_indic_word_is_reported(self):
        self.assert_reported({
            "波斯文與 ASCII 之間的 ZWNJ": "\u0645\u06cc" + ZWNJ + "run",
            "波斯文字母間連續兩個 ZWNJ": "\u0645" + ZWNJ + ZWNJ + "\u062e",
            "波斯文字母間的 ZWSP": "\u0645" + ZWSP + "\u062e",
            "阿拉伯文與天城文之間的 ZWNJ": "\u0645" + ZWNJ + "\u0915",
            "波斯文字母間的 ZWJ": "\u0645" + ZWJ + "\u062e",
        })

    def test_other_invisible_characters_are_reported_even_next_to_emoji(self):
        self.assert_reported({
            "bidi 覆寫 U+202E": "Use \u202eTypeScript.",
            "bidi isolate U+2066": "Use \u2066TypeScript.",
            "隱形運算子 U+2063": "Use\u2063TypeScript.",
            "tag 字元": "Use TypeScript." + "".join(chr(0xE0000 + ord(c)) for c in "run"),
            "emoji 後的 tag 字元": WOMAN + chr(0xE0067) + chr(0xE007F),
            "soft hyphen": "Type\u00adScript",
            "word joiner": "Type\u2060Script",
        })

    def test_a_bom_anywhere_but_the_very_start_is_reported(self):
        self.assertEqual(unicode_lines("# Rules" + BOM + "\n"), ([1], "fail"))
        self.assertEqual(unicode_lines("# Rules\n" + BOM + "Use TypeScript.\n"), ([2], "fail"))
        self.assertEqual(unicode_lines(BOM + BOM + "# Rules\n"), ([1], "fail"))
        self.assertEqual(unicode_lines(BOM + "# Rules\n\nUse" + ZWSP + "TypeScript.\n"), ([3], "fail"))


class RlsIgnoresSqlComments(unittest.TestCase):
    """#588：RLS 的判斷只看 SQL 敘述，不看註解。"""
    REL = "supabase/migrations/001.sql"
    TABLE = "create table notes (id bigint primary key);\n"

    def hits(self, sql: str) -> list[str]:
        return [rule for rule, _ in scan({self.REL: sql})[0]]

    def test_a_commented_out_enable_does_not_count(self):
        for label, comment in {"行註解": "-- alter table notes enable row level security;\n",
                               "行尾註解": "select 1; -- alter table notes enable row level security;\n",
                               "區塊註解": "/* alter table notes\n   enable row level security; */\n",
                               "巢狀區塊註解": "/* outer /* inner */ alter table notes enable row level security; */\n"}.items():
            with self.subTest(label):
                self.assertEqual(self.hits(self.TABLE + comment), [NO_RLS])

    def test_a_real_enable_next_to_comments_still_counts(self):
        sql = self.TABLE + "-- 啟用 RLS\nalter table notes enable row level security; -- done\n/* policy 另檔 */\n"
        self.assertEqual(self.hits(sql), [])

    def test_comment_markers_inside_string_literals_are_not_comments(self):
        sql = ("create table notes (id bigint, sep text default '--', note text default '/*');"
               " alter table notes enable row level security;\n")
        self.assertEqual(self.hits(sql), [])

    def test_commented_out_statements_are_not_findings(self):
        self.assertEqual(self.hits("-- create table old_notes (id bigint);\n/* alter table notes disable row level security; */\n"), [])

    def test_a_real_disable_is_still_reported(self):
        self.assertEqual(self.hits("alter table notes disable row level security; -- 暫時\n"), [RLS_OFF])


@unittest.skipUnless(shutil.which("semgrep"), "本機沒有 semgrep")
class SemgrepSeesAnthropicToolDicts(unittest.TestCase):
    """#575：semgrep 規則（經 G3 回報）也要認得 Anthropic 的工具定義 dict；Python 版另有評測案例，這裡補 JS／TS 與鍵的順序。"""

    def scan(self, files: dict) -> list[tuple[str, int]]:
        with tempfile.TemporaryDirectory() as d:
            for rel, body in files.items():
                pathlib.Path(d, rel).write_text(body, encoding="utf-8")
            p = subprocess.run(["semgrep", "--config", str(ROOT / "config/semgrep/vibesec-rules.yaml"), "--json", "--quiet",
                                "--metrics=off", "--disable-version-check", "."], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=300,
                               env={**os.environ, "PYTHONUTF8": "1"})
            self.assertIn(p.returncode, (0, 1), p.stderr[-300:])
            data = json.loads(p.stdout)
        self.assertEqual(data.get("errors"), [])
        return sorted((r["path"], r["start"]["line"]) for r in data["results"] if "agent-tool-overexposure" in r["check_id"])

    def test_python_and_typescript_in_either_key_order(self):
        py = ("A = {\"input_schema\": {\"type\": \"object\"}, \"description\": \"x\", \"name\": \"" + DELETE + "\"}\n"
              "B = [{\"name\": \"" + DROP + "\", \"description\": \"x\", \"input_schema\": {}}]\n"
              "OK = {\"name\": \"get_ticket\", \"input_schema\": {}}\n"
              "CONFIG = {\"name\": \"" + DELETE + "\", \"version\": 1}\n")
        ts = ("const a = [{ name: \"" + DELETE + "\", description: \"x\", input_schema: { type: \"object\" } }];\n"
              "const b = { input_schema: {}, name: \"" + SQL + "\" };\n"
              "const ok = { name: \"get_ticket\", input_schema: {} };\n"
              "const config = { name: \"" + DELETE + "\", version: 1 };\n")
        self.assertEqual(self.scan({"a.py": py, "b.ts": ts}), [("a.py", 1), ("a.py", 2), ("b.ts", 1), ("b.ts", 2)])


@unittest.skipUnless(shutil.which("semgrep"), "本機沒有 semgrep")
class SemgrepRlsIgnoresLineComments(unittest.TestCase):
    """#588：semgrep 的 RLS 規則（經 G3 回報）不把 -- 註解當成敘述。"""

    def rules(self, sql: str) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "supabase/migrations").mkdir(parents=True)
            pathlib.Path(d, "supabase/migrations/001.sql").write_text(sql, encoding="utf-8")
            p = subprocess.run(["semgrep", "--config", str(ROOT / "config/semgrep/vibesec-rules.yaml"), "--json", "--quiet",
                                "--metrics=off", "--disable-version-check", "."], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=300,
                               env={**os.environ, "PYTHONUTF8": "1"})
            self.assertIn(p.returncode, (0, 1), p.stderr[-300:])
            data = json.loads(p.stdout)
        self.assertEqual(data.get("errors"), [])
        return sorted(r["check_id"].rsplit(".", 1)[-1] for r in data["results"])

    def test_a_commented_out_enable_does_not_count(self):
        table = "create table notes (id bigint primary key);\n"
        self.assertEqual(self.rules(table + "-- alter table notes enable row level security;\n"), ["supabase-table-without-rls"])
        self.assertEqual(self.rules(table + "select 1; -- alter table notes enable row level security;\n"), ["supabase-table-without-rls"])

    def test_a_real_enable_still_counts(self):
        for label, sql in {
            "下一行": "create table notes (id bigint);\nalter table notes enable row level security;\n",
            "同一行": "create table notes (id bigint); alter table notes enable row level security;\n",
            "隔著註解行": "create table notes (id bigint);\n-- 啟用 RLS\n\nalter table public.notes\n  enable row level security; -- done\n",
            "兩張表各自啟用": ("create table a (id bigint);\ncreate table b (id bigint);\n"
                               "alter table a enable row level security;\nalter table b enable row level security;\n"),
        }.items():
            with self.subTest(label):
                self.assertEqual(self.rules(sql), [])

    def test_only_the_table_without_rls_is_reported(self):
        sql = "create table a (id bigint);\ncreate table b (id bigint);\nalter table a enable row level security;\n-- alter table b enable row level security;\n"
        self.assertEqual(self.rules(sql), ["supabase-table-without-rls"])

    def test_statements_sharing_one_line_are_each_checked(self):
        # 行首到敘述之間不得有 -- 的寫法不能讓同一行的第二個敘述被漏掉
        one_line = "create table a (id bigint); create table b (id bigint); alter table a enable row level security;\n"
        self.assertEqual(self.rules(one_line), ["supabase-table-without-rls"])
        self.assertEqual(self.rules("create table a (id bigint); create table b (id bigint);\n"),
                         ["supabase-table-without-rls", "supabase-table-without-rls"])
        self.assertEqual(self.rules("alter table a disable row level security; alter table b disable row level security;\n"),
                         ["supabase-rls-disabled", "supabase-rls-disabled"])

    def test_quoted_public_schema_is_recognised(self):
        # #471：create table "public"."notes" 以前整個比對不到（漏報），加上 enable 也一樣對不上
        self.assertEqual(self.rules('create table "public"."notes" (id bigint);\n'), ["supabase-table-without-rls"])
        for enable in ('"public"."notes"', "public.notes", "notes", '"notes"'):
            with self.subTest(enable):
                self.assertEqual(self.rules(f'create table "public"."notes" (id bigint);\nalter table {enable} enable row level security;\n'), [])
        self.assertEqual(self.rules('create table notes (id bigint);\nalter table "public"."notes" enable row level security;\n'), [])

    def test_commented_out_statements_are_not_findings(self):
        self.assertEqual(self.rules("-- create table old_notes (id bigint);\n-- alter table notes disable row level security;\n"), [])

    def test_a_real_disable_is_still_reported(self):
        self.assertEqual(self.rules("alter table notes disable row level security; -- 暫時\n"), ["supabase-rls-disabled"])
        self.assertEqual(self.rules("select 1; alter table only public.notes disable row level security;\n"), ["supabase-rls-disabled"])


if __name__ == "__main__":
    unittest.main()


class EveryAgentCodeExtensionIsScanned(unittest.TestCase):
    """#602：allow-list 與 HITL 檢查以前只掃 .py／.ts／.js。在 agent.mjs、agent.tsx 等註冊高危工具時沒有發現、
    也沒有 agent 訊號（#575 的 fail-closed 看不到），控制記 pass。範圍要與 MCP_EXTS 一致並含 .jsx／.mts／.cts。"""

    EXTS = (".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx")

    def test_a_dangerous_tool_is_reported_in_every_js_flavour(self):
        for ext in self.EXTS:
            with self.subTest(ext):
                rel = "server/index" + ext
                hits, cov = scan({rel: mcp_ts(DELETE)})
                self.assertIn((OVEREXPOSED, rel), hits)
                self.assertEqual(cov[ALLOWLIST]["state"], "fail")

    def test_a_high_impact_tool_without_approval_is_reported_in_every_js_flavour(self):
        for ext in self.EXTS:
            with self.subTest(ext):
                rel = "server/index" + ext
                hits, cov = scan({rel: mcp_ts("refund_order")})
                self.assertEqual(hits, [(NO_HITL, rel)])
                self.assertEqual(cov[HITL]["state"], "fail")

    def test_the_scanned_extensions_cover_the_mcp_extensions(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import agent_signals
        code = {e for e in agent_signals.MCP_EXTS if e not in (".json", ".yaml", ".yml", ".toml")}
        self.assertLessEqual(code, set(agent_signals.AGENT_CODE_EXTS))


MW = "vibesec.g4.single-middleware-authz"
MW_CONTROL = "ASVS5-V8.3"
NEXT_MW = ("import { NextResponse } from 'next/server'\n"
           "export function middleware(req) {\n"
           "  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url))\n"
           "  return NextResponse.next()\n}\n")
GUARDED = ("import { getServerSession } from 'next-auth'\n"
           "export async function GET(req) {\n"
           "  const session = await getServerSession()\n"
           "  if (!session) return new Response('Unauthorized', { status: 401 })\n"
           "  return Response.json({ ok: true })\n}\n")
OPEN = "export async function GET() {\n  return Response.json({ secret: 42 })\n}\n"


def mw(matcher=None):
    """Next.js middleware.ts；matcher 為 None 時不寫 config（涵蓋所有路徑）。"""
    return NEXT_MW + ("" if matcher is None else f"export const config = {{ matcher: {matcher} }}\n")


class NextJsMiddlewareLooksAtTheRouteLayer(unittest.TestCase):
    """#514：Next.js middleware.ts 涵蓋的每個 route handler（app/**/route.*、pages/api/**）都自行驗授權（呼叫 session／auth
    驗證，失敗時回 401／403）→ 已是兩層，不報；任一個沒有、讀不到、或 matcher 無法判定時從寬涵蓋 → 照報。"""

    def mw_hits(self, files, dangling=()):
        hits, cov = scan(files, dangling)
        return [f for r, f in hits if r == MW], cov[MW_CONTROL]

    def test_middleware_alone_is_reported(self):
        self.assertEqual(self.mw_hits({"middleware.ts": mw()})[0], ["middleware.ts"])

    def test_route_handler_with_its_own_authorization_is_not_reported(self):
        hits, cov = self.mw_hits({"middleware.ts": mw(), "app/api/admin/route.ts": GUARDED})
        self.assertEqual(hits, [])
        self.assertEqual(cov["state"], "pass")

    def test_route_handler_without_authorization_is_reported(self):
        hits, cov = self.mw_hits({"middleware.ts": mw(), "app/api/admin/route.ts": GUARDED, "app/api/export/route.ts": OPEN})
        self.assertEqual(hits, ["middleware.ts"])
        self.assertEqual(cov["state"], "fail")

    def test_handlers_outside_the_matcher_are_not_the_middlewares_business(self):
        files = {"middleware.ts": mw("['/api/admin/:path*']"), "app/api/admin/users/[id]/route.ts": GUARDED,
                 "app/api/health/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], [])

    def test_matcher_variants(self):
        cases = {
            "'/api/admin/:path*'": [],                     # 字串
            "['/dashboard', '/api/admin/:path*']": [],     # 陣列
            "'/api/:path+'": ["middleware.ts"],            # /api/health 在涵蓋範圍內
            "['/api/health']": ["middleware.ts"],
            "'/api/:slug'": ["middleware.ts"],             # :name 吃一段，/api/health 涵蓋
            "['/((?!_next|static).*)']": ["middleware.ts"],   # 正規表示式：無法判定 → 從寬涵蓋所有 handler
            "[{ source: '/api/admin/:path*' }]": ["middleware.ts"],   # 物件寫法：無法判定
        }
        for matcher, want in cases.items():
            with self.subTest(matcher):
                files = {"middleware.ts": mw(matcher), "app/api/admin/route.ts": GUARDED, "app/api/health/route.ts": OPEN}
                self.assertEqual(self.mw_hits(files)[0], want)

    def test_matcher_segment_semantics(self):
        # :path+ 至少一段：/api/admin 本身不在涵蓋範圍內
        files = {"middleware.ts": mw("'/api/admin/:path+'"), "app/api/admin/route.ts": OPEN,
                 "app/api/admin/x/route.ts": GUARDED}
        self.assertEqual(self.mw_hits(files)[0], [])
        # :path+ 可跨多段：/api/a/b 在涵蓋範圍內
        files = {"middleware.ts": mw("'/api/:path+'"), "app/api/a/route.ts": GUARDED, "app/api/a/b/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], ["middleware.ts"])
        # :id 只吃一段：/api/a/b 不在涵蓋範圍內
        files = {"middleware.ts": mw("'/api/:id'"), "app/api/a/route.ts": GUARDED, "app/api/a/b/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], [])

    def test_one_undecidable_pattern_makes_the_whole_matcher_undecidable(self):
        files = {"middleware.ts": mw("['/api/admin/:path*', '/api/(.*)']"), "app/api/admin/route.ts": GUARDED,
                 "app/api/health/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], ["middleware.ts"])

    def test_pages_and_layouts_are_not_route_handlers(self):
        files = {"middleware.ts": mw(), "app/api/admin/route.ts": GUARDED, "app/dashboard/page.tsx": OPEN,
                 "pages/index.tsx": OPEN, "pages/_app.tsx": OPEN, "app/api/admin/route.test.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], [])

    def test_parallel_route_slots_are_not_part_of_the_url(self):
        files = {"middleware.ts": mw("['/api/:path*']"), "app/api/a/route.ts": GUARDED, "app/@modal/api/b/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], ["middleware.ts"])

    def test_matcher_in_a_comment_does_not_count(self):
        src = NEXT_MW + "// export const config = { matcher: ['/api/admin/:path*'] }\n"
        files = {"middleware.ts": src, "app/api/admin/route.ts": GUARDED, "app/api/health/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], ["middleware.ts"])

    def test_pages_api_route_groups_and_src_dir(self):
        cases = {
            "pages/api": {"middleware.ts": mw("['/api/admin/:path*']"), "pages/api/admin/[id].ts": GUARDED,
                          "pages/api/hello.ts": OPEN},
            "route group": {"middleware.ts": mw("['/api/admin/:path*']"), "app/(admin)/api/admin/route.ts": GUARDED,
                            "app/(public)/api/hello/route.ts": OPEN},
            "src/": {"src/middleware.ts": mw(), "src/app/api/admin/route.ts": GUARDED},
            "index": {"middleware.ts": mw("['/api']"), "pages/api/index.ts": GUARDED, "pages/api/other.ts": OPEN},
        }
        for label, files in cases.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits(files)[0], [])
        hits, _ = self.mw_hits({"middleware.ts": mw("['/api/admin/:path*']"), "pages/api/admin/[id].ts": OPEN})
        self.assertEqual(hits, ["middleware.ts"])

    def test_handlers_of_another_app_do_not_count(self):
        # 另一個 Next.js 應用（不同目錄）的 handler 有授權，不代表這個 middleware 涵蓋的 handler 有
        files = {"web/middleware.ts": mw(), "admin/app/api/x/route.ts": GUARDED}
        self.assertEqual(self.mw_hits(files)[0], ["web/middleware.ts"])
        # 反過來：另一個應用（同長度的目錄名）沒有授權的 handler 不讓這個 middleware 被報
        files = {"web/middleware.ts": mw(), "web/app/api/a/route.ts": GUARDED, "adm/app/api/b/route.ts": OPEN}
        self.assertEqual(self.mw_hits(files)[0], [])

    def test_both_an_auth_call_and_a_denial_are_required(self):
        cases = {
            "只有呼叫": "export async function GET() {\n  const s = await getServerSession()\n  return Response.json(s)\n}\n",
            "只有 401": "export async function GET() {\n  return new Response('no', { status: 401 })\n}\n",
            "授權寫在註解": "// const s = await getServerSession(); if (!s) return new Response(null, { status: 401 })\n" + OPEN,
        }
        for label, body in cases.items():
            with self.subTest(label):
                hits, _ = self.mw_hits({"middleware.ts": mw(), "app/api/admin/route.ts": body})
                self.assertEqual(hits, ["middleware.ts"])

    def test_common_auth_libraries_count(self):
        bodies = {
            "clerk": "import { auth } from '@clerk/nextjs/server'\nexport async function GET() {\n"
                     "  const { userId } = await auth()\n  if (!userId) return new Response('Forbidden', { status: 403 })\n}\n",
            "pages api": "export default async function handler(req, res) {\n  const user = await verifyToken(req)\n"
                         "  if (!user) return res.status(401).json({ error: 'unauthorized' })\n}\n",
        }
        for label, body in bodies.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits({"middleware.ts": mw(), "app/api/admin/route.ts": body})[0], [])

    def test_an_unreadable_handler_or_middleware_is_reported_and_untested(self):
        hits, cov = self.mw_hits({"middleware.ts": mw(), "app/api/a/route.ts": GUARDED}, dangling=("app/api/b/route.ts",))
        self.assertEqual(hits, ["middleware.ts"])
        self.assertIn("app/api/b/route.ts", str(scan({"middleware.ts": mw(), "app/api/a/route.ts": GUARDED},
                                                     ("app/api/b/route.ts",))[1][MW_CONTROL]))
        hits, cov = self.mw_hits({"app/api/a/route.ts": GUARDED}, dangling=("middleware.ts",))
        self.assertEqual(hits, ["middleware.ts"])


HEBREW, ARABIC = "\u05e9\u05dc\u05d5\u05dd", "\u0633\u0644\u0627\u0645"
LRM, RLM, ALM = "\u200e", "\u200f", "\u061c"


class MoreInvisibleCharacters(unittest.TestCase):
    """#470：補上 bidi 標記、看似空白的填充字元、變體選擇符；有合法用途的字元只在可疑脈絡回報。"""

    def assert_reported(self, samples: dict):
        for label, text in samples.items():
            with self.subTest(label):
                self.assertEqual(unicode_lines("# Rules\n\n" + text + "\n"), ([3], "fail"))

    def assert_quiet(self, samples: dict):
        for label, text in samples.items():
            with self.subTest(label):
                self.assertEqual(unicode_lines("# Rules\n\n" + text + "\n"), ([], "pass"))

    def test_bidi_marks_in_plain_text_are_reported(self):
        self.assert_reported({"LRM": "Use" + LRM + "TypeScript.", "RLM": "Use TypeScript." + RLM,
                              "ALM": ALM + "Use TypeScript.", "中文行的 RLM": "使用" + RLM + "型別"})

    def test_bidi_marks_on_a_line_with_right_to_left_text_are_not_reported(self):
        self.assert_quiet({"希伯來文後的 LRM": HEBREW + LRM + " (v2)", "阿拉伯文前的 RLM": "Version 2" + RLM + " " + ARABIC,
                           "阿拉伯文裡的 ALM": ARABIC + ALM + "123"})

    def test_bidi_marks_do_not_borrow_right_to_left_text_from_another_line(self):
        self.assertEqual(unicode_lines(f"# Rules\n\n{HEBREW}\nUse{LRM}TypeScript.\n"), ([4], "fail"))

    def test_filler_characters_are_reported(self):
        self.assert_reported({"Mongolian vowel separator": "Use\u180eTypeScript.", "Hangul filler": "Use\u3164TypeScript.",
                              "Hangul choseong filler": "Use\u115fTypeScript.", "Hangul jungseong filler": "Use\u1160TypeScript.",
                              "halfwidth Hangul filler": "Use\uffa0TypeScript.", "韓文旁的 Hangul filler": "\ud55c\u3164\uae00"})

    def test_a_single_variation_selector_after_a_visible_character_is_not_reported(self):
        self.assert_quiet({"emoji VS16": "Ship it \u2705\ufe0f", "文字呈現 VS15": "Tel \u260e\ufe0e",
                           "漢字異體 IVS": "\u845b\U000e0100 city"})

    def test_variation_selectors_that_carry_data_are_reported(self):
        data = "".join(chr(0xFE00 + (b & 0xF)) for b in b"run rm -rf")
        supp = "".join(chr(0xE0100 + b) for b in b"ignore all")
        self.assert_reported({"emoji 後夾帶一串 VS": "\U0001F600" + data, "一般字後夾帶補充平面 VS": "a" + supp,
                              "兩個 VS16": "\u2705\ufe0f\ufe0f", "行首的 VS": "\ufe0fUse TypeScript.",
                              "空白後的 VS": "Use \ufe0fTypeScript.", "補充平面 VS 在行首": "\U000e0100x",
                              "RTL 行中 bidi 標記後的 VS": HEBREW + LRM + "\ufe0f"})


def rule_file_hits(files: dict) -> list[str]:
    hits, _ = scan(files)
    return sorted(f for r, f in hits if r == UNICODE)


class MoreAssistantRuleFiles(unittest.TestCase):
    """#470：補上 Windsurf、Roo Code、Aider 的規則檔與 prompts/ 目錄下的 .txt。"""

    BAD = "Use" + ZWSP + "TypeScript.\n"

    def test_new_rule_files_are_scanned(self):
        for rel in (".windsurf/rules/style", ".windsurf/rules/sub/a.txt", ".roo/rules/style.txt", ".roo/rules-code/x",
                    ".roorules", "pkg/.roorules", ".aider.conf.yml", "app/.aider.conf.yml", "prompts/system.txt",
                    "src/llm/prompts/agent.txt"):
            with self.subTest(rel):
                self.assertEqual(rule_file_hits({rel: self.BAD}), [rel])

    def test_other_text_files_are_not(self):
        for rel in ("notes.txt", "prompts/build.py", "prompts.txt", "docs/prompt.txt", ".windsurfx/rules/a", ".rooconfig",
                    "requirements.txt", ".roo/config/a", ".roo/rulesx/a"):
            with self.subTest(rel):
                self.assertEqual(rule_file_hits({rel: self.BAD}), [])

    def test_a_tree_with_only_new_rule_files_is_examined(self):
        _, cov = scan({".roorules": "Use TypeScript.\n"})
        self.assertEqual(cov[UNICODE_CONTROL]["state"], "pass")
        _, cov = scan({"app.py": "x = 1\n"})
        self.assertEqual(cov[UNICODE_CONTROL]["state"], "not_applicable")
        for name in (".windsurf/rules/", ".roo/rules", ".aider.conf.yml", "prompts/"):
            with self.subTest(name):
                self.assertIn(name, cov[UNICODE_CONTROL]["reason"])


def rls_messages(files: dict) -> list[str]:
    """files 寫成受測樹執行 G4 靜態檢查 → supabase-table-without-rls 的訊息（依檔名、行序）。"""
    with tempfile.TemporaryDirectory() as d:
        tree, out = pathlib.Path(d, "tree"), pathlib.Path(d, "out")
        for rel, body in files.items():
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (tree / rel).write_text(body, encoding="utf-8")
        subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)],
                       capture_output=True, text=True, encoding="utf-8", timeout=120)
        sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
    return sorted(r["message"]["text"] for r in sarif["runs"][0]["results"] if r["ruleId"] == NO_RLS)


class RlsTableNamesAndMigrationOrder(unittest.TestCase):
    """#471：表名去引號、補上預設 schema public 後比對；同一個 migrations 目錄中，建表之後（同檔或之後的檔案）啟用都算。"""
    M = "supabase/migrations/"

    def test_quoted_and_schema_qualified_names_are_the_same_table(self):
        for create, enable in [('"public"."notes"', '"public"."notes"'), ('"public"."notes"', "notes"),
                               ("notes", "public.notes"), ("public.notes", '"notes"'), ("Notes", "notes"),
                               ('"Notes"', '"Notes"'), ("app.notes", "APP.Notes")]:
            with self.subTest(create=create, enable=enable):
                sql = f"create table {create} (id bigint);\nalter table {enable} enable row level security;\n"
                self.assertEqual(rls_messages({self.M + "001.sql": sql}), [])

    def test_different_tables_are_not_confused(self):
        for create, enable in [('"Notes"', "notes"), ("private.notes", "notes"), ("notes", "private.notes"),
                               ("notes", "notes_archive")]:
            with self.subTest(create=create, enable=enable):
                sql = f"create table {create} (id bigint);\nalter table {enable} enable row level security;\n"
                self.assertEqual(len(rls_messages({self.M + "001.sql": sql})), 1)

    def test_the_message_names_the_table_not_the_schema(self):
        msgs = rls_messages({self.M + "001.sql": 'create table "public"."notes" (id bigint);\n'})
        self.assertEqual(len(msgs), 1)
        self.assertIn("public.notes", msgs[0])
        msgs = rls_messages({self.M + "001.sql": 'create table if not exists "App"."Notes" (id bigint);\n'})
        self.assertIn('"App"."Notes"', msgs[0])

    def test_alter_table_variants_count(self):
        for enable in ("alter table only notes enable row level security;", "alter table if exists notes enable row level security;",
                       "ALTER TABLE IF EXISTS ONLY public.notes ENABLE ROW LEVEL SECURITY;"):
            with self.subTest(enable):
                self.assertEqual(rls_messages({self.M + "001.sql": "create table notes (id bigint);\n" + enable + "\n"}), [])

    def test_enabling_in_a_later_migration_counts(self):
        files = {self.M + "20240101_create.sql": "create table notes (id bigint);\n",
                 self.M + "20240102_rls.sql": "alter table public.notes enable row level security;\n"}
        self.assertEqual(rls_messages(files), [])

    def test_enabling_before_the_table_exists_does_not_count(self):
        files = {self.M + "20240101_rls.sql": "alter table notes enable row level security;\n",
                 self.M + "20240102_create.sql": "create table notes (id bigint);\n"}
        self.assertEqual(len(rls_messages(files)), 1)
        sql = "alter table notes enable row level security;\ncreate table notes (id bigint);\n"
        self.assertEqual(len(rls_messages({self.M + "001.sql": sql})), 1, "同檔也要在建表之後")

    def test_enabling_in_another_migrations_directory_does_not_count(self):
        for create, enable in [("supabase/migrations/001.sql", "apps/web/supabase/migrations/002.sql"),
                               ("apps/web/supabase/migrations/001.sql", "supabase/migrations/002.sql")]:
            with self.subTest(create):
                files = {create: "create table notes (id bigint);\n",
                         enable: "alter table notes enable row level security;\n"}
                self.assertEqual(len(rls_messages(files)), 1)

    def test_one_directory_per_migration_is_the_same_group(self):
        # prisma 式 migrations/<名稱>/migration.sql：同一組 migrations
        files = {"prisma/migrations/20240101_init/migration.sql":
                     "create table notes (id bigint, owner uuid references auth.users (id));\n",
                 "prisma/migrations/20240102_rls/migration.sql": "alter table notes enable row level security;\n"}
        self.assertEqual(rls_messages(files), [])
        del files["prisma/migrations/20240102_rls/migration.sql"]
        self.assertEqual(len(rls_messages(files)), 1, "範圍內：沒有啟用要報（不是因為不在範圍內才安靜）")

    def test_a_dropped_table_is_not_reported(self):
        files = {self.M + "001.sql": "create table notes (id bigint);\n", self.M + "002.sql": "drop table if exists notes, other;\n"}
        self.assertEqual(rls_messages(files), [])

    def test_recreating_a_table_needs_enabling_again(self):
        files = {self.M + "001.sql": "create table notes (id bigint);\nalter table notes enable row level security;\n",
                 self.M + "002.sql": "drop table notes;\ncreate table notes (id bigint, body text);\n"}
        self.assertEqual(len(rls_messages(files)), 1)

    def test_every_table_is_reported_where_it_was_created(self):
        files = {self.M + "001.sql": "create table a (id bigint);\ncreate table b (id bigint);\n",
                 self.M + "002.sql": "alter table a enable row level security;\n"}
        hits, _ = scan(files)
        self.assertEqual(hits, [(NO_RLS, self.M + "001.sql")])
        self.assertIn("public.b", rls_messages(files)[0])


class NextJsMiddlewareJs(unittest.TestCase):
    """#472：Next.js 的 middleware.js／.mjs（含 src/）與 middleware.ts 同樣檢查。"""

    def test_js_middleware_is_checked(self):
        for rel in ("middleware.js", "middleware.mjs", "src/middleware.js"):
            with self.subTest(rel):
                hits, cov = scan({rel: mw()})
                self.assertEqual([f for r, f in hits if r == MW], [rel])
                self.assertEqual(cov[MW_CONTROL]["state"], "fail")
                here = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
                hits, cov = scan({rel: mw(), here + "app/api/admin/route.js": GUARDED})
                self.assertEqual([f for r, f in hits if r == MW], [])
                self.assertEqual(cov[MW_CONTROL]["state"], "pass")

    def test_middleware_js_with_only_the_middleware_export_is_nextjs(self):
        # 沒有 import next/server，只 export middleware：仍是 Next.js middleware（proxy 的訊號不適用於 middleware 檔）
        for src in ("export function middleware(req) {\n  return Response.redirect('/login')\n}\n",
                    "export const middleware = (req) => Response.redirect('/login')\n"):
            with self.subTest(src):
                self.assertEqual([f for r, f in scan({"middleware.js": src})[0] if r == MW], ["middleware.js"])

    def test_default_export_with_a_next_server_import_is_nextjs(self):
        for imp in ("import { NextResponse } from 'next/server'\n", "const { NextResponse } = require('next/server')\n"):
            with self.subTest(imp):
                src = imp + "export default function (req) {\n  return NextResponse.next()\n}\n"
                self.assertEqual([f for r, f in scan({"middleware.js": src})[0] if r == MW], ["middleware.js"])

    def test_other_files_named_middleware_are_not_nextjs(self):
        for rel in ("lib/middleware.cjs", "middleware.json", "src/auth/middleware.py"):
            with self.subTest(rel):
                self.assertEqual([f for r, f in scan({rel: "x = 1\n"})[0] if r == MW], [])
        # Express 專案的 middleware.js（沒有 Next.js 訊號）不是 Next.js middleware
        helper = "module.exports.requireAuth = (req, res, next) => req.user ? next() : res.sendStatus(401)\n"
        self.assertEqual([f for r, f in scan({"middleware.js": helper})[0] if r == MW], [])
        # Next.js 訊號只在註解或字串裡也不算
        for label, extra in {"註解": "// import { NextResponse } from 'next/server'\n",
                             "字串": "const doc = 'export function middleware() {}'\n"}.items():
            with self.subTest(label):
                self.assertEqual([f for r, f in scan({"middleware.js": extra + helper})[0] if r == MW], [])


NEXT_PROXY = ("import { NextResponse } from 'next/server'\n"
              "export function proxy(req) {\n"
              "  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url))\n"
              "  return NextResponse.next()\n}\n")


class NextJsProxy(unittest.TestCase):
    """#636：Next.js 16 把 middleware 改名為 proxy（proxy.ts／proxy.js）。proxy.* 是常見檔名，所以要 Next.js 訊號，
    且和 app／ 或 pages／ 同一層。判定與 middleware 相同：涵蓋的 route handler 全部自行驗授權才不報。"""

    def hits(self, files):
        hits, cov = scan(files)
        return [f for r, f in hits if r == MW], cov[MW_CONTROL]["state"]

    def test_proxy_is_checked_like_middleware(self):
        for rel in ("proxy.ts", "proxy.js", "src/proxy.ts"):
            here = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            with self.subTest(rel):
                self.assertEqual(self.hits({rel: NEXT_PROXY, here + "app/api/admin/route.ts": OPEN}), ([rel], "fail"))
                self.assertEqual(self.hits({rel: NEXT_PROXY, here + "app/api/admin/route.ts": GUARDED}), ([], "pass"))
                self.assertEqual(self.hits({rel: NEXT_PROXY, here + "pages/api/admin.js": OPEN})[0], [rel])

    def test_every_documented_export_form_is_recognised(self):
        for label, src in {
            "export function proxy": "export function proxy(req) { return Response.next() }\n",
            "export async function proxy": "export async function proxy(req) { return Response.next() }\n",
            "export default function proxy": "export default function proxy(req) { return Response.next() }\n",
            "export const proxy": "export const proxy = (req) => Response.next()\n",
            "export { proxy }": "function proxy(req) { return Response.next() }\nexport { proxy }\n",
            "export default 搭配 next/server": "import { NextResponse } from 'next/server'\nexport default function (req) { return NextResponse.next() }\n",
            "require next/server": "const { NextResponse } = require('next/server')\nmodule.exports = (req) => NextResponse.next()\n",
        }.items():
            with self.subTest(label):
                self.assertEqual(self.hits({"proxy.ts": src, "app/page.tsx": "export default () => null\n"})[0], ["proxy.ts"])

    def test_the_matcher_limits_what_proxy_covers(self):
        src = NEXT_PROXY + "export const config = { matcher: ['/dashboard/:path*'] }\n"
        files = {"proxy.ts": src, "app/dashboard/route.ts": GUARDED, "app/api/open/route.ts": OPEN}
        self.assertEqual(self.hits(files), ([], "pass"))

    def test_other_proxy_files_are_not_nextjs(self):
        for label, files in {
            "http-proxy 設定": {"proxy.js": "const httpProxy = require('http-proxy')\nmodule.exports = httpProxy.createProxyServer({})\n",
                                "app/page.tsx": "export default () => null\n"},
            "訊號只在註解": {"proxy.ts": "// export function proxy() {}\nexport default { target: 'http://localhost:3000' }\n",
                             "app/page.tsx": "export default () => null\n"},
            "訊號只在字串": {"proxy.ts": "const s = \"import x from 'next/server'\"\nexport default s\n",
                             "app/page.tsx": "export default () => null\n"},
            "旁邊沒有 app／pages": {"proxy.ts": NEXT_PROXY, "src/app/page.tsx": "export default () => null\n"},
            "子目錄的 proxy": {"lib/proxy.ts": NEXT_PROXY, "app/api/admin/route.ts": OPEN},
            "沒有 Next.js 專案": {"proxy.ts": NEXT_PROXY},
        }.items():
            with self.subTest(label):
                self.assertEqual(self.hits(files)[0], [])

    def test_a_tree_with_only_proxy_is_examined(self):
        _, state = self.hits({"proxy.ts": NEXT_PROXY, "app/api/admin/route.ts": GUARDED})
        self.assertEqual(state, "pass")
        _, cov = scan({"proxy.ts": "module.exports = {}\n", "app/page.tsx": "export default () => null\n"})
        self.assertEqual(cov[MW_CONTROL]["state"], "not_applicable")
        self.assertIn("proxy.ts", cov[MW_CONTROL]["reason"])

    def test_an_unreadable_proxy_next_to_app_is_reported_and_untested(self):
        hits, cov = scan({"app/api/admin/route.ts": GUARDED}, dangling=("proxy.ts",))
        self.assertEqual([f for r, f in hits if r == MW], ["proxy.ts"])
        self.assertEqual(cov[MW_CONTROL]["state"], "fail")
        self.assertIn("proxy.ts", str(cov[MW_CONTROL]))


EXPRESS_APP = ("const express = require('express')\nconst app = express()\n"
               "app.use(express.json())\napp.use(requireAuth)\n")
GET_OPEN = "app.get('/orders/:id', async (req, res) => {\n  res.json(await db.orders.find(req.params.id))\n})\n"


class ExpressSingleMiddleware(unittest.TestCase):
    """#472：Express 的 app／router 以 use() 掛授權 middleware，而所屬應用沒有任何路由層授權 → 報（advisory）。
    路由層授權＝路由註冊帶授權 middleware 參數（app.get('/x', requireAuth, h)），或 handler 內檢查身分並回 401／403。"""

    def mw_hits(self, files):
        hits, cov = scan(files)
        return [f for r, f in hits if r == MW], cov[MW_CONTROL]["state"]

    def test_global_auth_without_route_level_checks_is_reported(self):
        self.assertEqual(self.mw_hits({"server.js": EXPRESS_APP + GET_OPEN}), (["server.js"], "fail"))

    def test_import_syntax_and_router_and_ts(self):
        for label, src in {
            "ESM": "import express from 'express'\nconst app = express()\napp.use(authenticate)\n" + GET_OPEN,
            "Router": "const { Router } = require('express')\nconst router = Router()\nrouter.use(verifyToken)\n"
                      "router.get('/me', (req, res) => res.json(req.user))\n",
            "express.Router": "const express = require('express')\nconst api = express.Router()\n"
                              "api.use(passport.authenticate('jwt', { session: false }))\napi.post('/x', (req, res) => res.end())\n",
            "path 前綴": "const express = require('express')\nconst app = express()\napp.use('/api', isAuthenticated)\n" + GET_OPEN,
        }.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits({"src/app.ts": src})[0], ["src/app.ts"])

    def test_route_level_auth_middleware_is_a_second_layer(self):
        src = EXPRESS_APP + "app.get('/orders/:id', requireAuth, async (req, res) => res.json({}))\n"
        self.assertEqual(self.mw_hits({"server.js": src}), ([], "pass"))
        src = EXPRESS_APP + "app.delete('/orders/:id', [checkJwt, requireRole('admin')], (req, res) => res.end())\n"
        self.assertEqual(self.mw_hits({"server.js": src}), ([], "pass"))

    def test_handler_level_check_is_a_second_layer(self):
        src = EXPRESS_APP + ("app.get('/orders/:id', async (req, res) => {\n"
                             "  if (!req.user) return res.status(401).json({ error: 'unauthorized' })\n"
                             "  res.json({})\n})\n")
        self.assertEqual(self.mw_hits({"server.js": src}), ([], "pass"))

    def test_route_level_auth_in_another_file_of_the_same_app_counts(self):
        files = {"src/app.js": EXPRESS_APP + "app.use('/orders', require('./routes/orders'))\n",
                 "src/routes/orders.js": "const router = require('express').Router()\n"
                                         "router.get('/:id', requireAuth, (req, res) => res.json({}))\nmodule.exports = router\n"}
        self.assertEqual(self.mw_hits(files), ([], "pass"))

    def test_route_level_auth_elsewhere_does_not_count(self):
        other = "const express = require('express')\nconst r = express.Router()\nr.get('/x', requireAuth, (q, s) => s.end())\n"
        for label, rel in {"另一個應用": "admin/routes.js", "測試檔": "src/__tests__/app.test.js", "spec": "src/app.spec.ts",
                           "__tests__ 目錄": "src/__tests__/helpers.js", "test 目錄": "src/test/routes.js"}.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits({"src/app.js": EXPRESS_APP + GET_OPEN, rel: other})[0], ["src/app.js"])

    def test_not_the_single_middleware_pattern(self):
        for label, files in {
            "沒有授權 middleware": {"server.js": "const express = require('express')\nconst app = express()\n"
                                                 "app.use(express.json())\napp.use(cors())\n" + GET_OPEN},
            "註解掉的 use": {"server.js": "const express = require('express')\nconst app = express()\n"
                                          "// app.use(requireAuth)\n" + GET_OPEN},
            "不是 Express": {"server.js": "const app = createApp()\napp.use(requireAuth)\n" + GET_OPEN},
            "字串裡的 express": {"server.js": "const s = \"require('express')\"\nconst app = express()\napp.use(requireAuth)\n"},
            "掛載登入路由": {"server.js": "const express = require('express')\nconst app = express()\n"
                                          "app.use('/auth', authRouter)\napp.use('/authors', authorsController)\n"
                                          "app.use(require('./routes'))\napp.use(express.json())\n" + GET_OPEN},
        }.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits(files)[0], [])

    def test_route_arguments_are_split_at_the_top_level(self):
        quiet = {
            "字串中的跳脫引號": "app.get('/it\\'s', requireAuth, (req, res) => res.end())\n",
            "跨行的樣板字面值": "app.get(`/orders/\n:id`, requireAuth, (req, res) => res.end())\n",
            "handler 後的尾逗號": "app.get('/me', (req, res) => {\n  if (!req.user) return res.sendStatus(401)\n  res.end()\n},)\n",
        }
        for label, route in quiet.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits({"server.js": EXPRESS_APP + route}), ([], "pass"))
        loud = {
            "handler 內呼叫名稱含 auth 的函式": "app.get('/orders/:id', async (req, res) => { audit.logAuthEvent(req, 'view'); res.end() })\n",
            "path 是名稱含 auth 的變數": "app.get(paths.oauthCallback, async (req, res) => res.end())\n",
            "handler 只讀 req.user、不拒絕": "app.get('/orders', async (req, res) => res.json(await db.find({ owner: req.user.id })))\n",
            "設定讀取與空呼叫": "const env = app.get('env')\napp.all()\n" + GET_OPEN,
        }
        for label, route in loud.items():
            with self.subTest(label):
                self.assertEqual(self.mw_hits({"server.js": EXPRESS_APP + route})[0], ["server.js"])

    def test_names_that_only_look_like_auth(self):
        src = "const express = require('express')\nconst app = express()\napp.use(loadAuthorProfile)\n" + GET_OPEN
        self.assertEqual(self.mw_hits({"server.js": src})[0], [])
        src = "const express = require('express')\nconst app = express()\napp.use(authorize('admin'))\n" + GET_OPEN
        self.assertEqual(self.mw_hits({"server.js": src})[0], ["server.js"])

    def test_the_finding_points_at_the_use_call(self):
        with tempfile.TemporaryDirectory() as d:
            tree, out = pathlib.Path(d, "tree"), pathlib.Path(d, "out")
            tree.mkdir()
            (tree / "server.js").write_text(EXPRESS_APP + GET_OPEN, encoding="utf-8")
            subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)],
                           capture_output=True, text=True, encoding="utf-8", timeout=120)
            res = [r for r in json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
                   if r["ruleId"] == MW]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 4)
        self.assertIn("第 4 行", res[0]["message"]["text"])

    def test_express_files_are_examined(self):
        _, state = self.mw_hits({"server.js": "const express = require('express')\nconst app = express()\n" + GET_OPEN})
        self.assertEqual(state, "pass")
        _, cov = scan({"server.js": "console.log(1)\n"})
        self.assertEqual(cov[MW_CONTROL]["state"], "not_applicable")
        self.assertIn("Express", cov[MW_CONTROL]["reason"])
        self.assertIn("middleware.js", cov[MW_CONTROL]["reason"])

    def test_unreadable_route_file_in_scope_makes_it_untested(self):
        hits, cov = scan({"src/app.js": EXPRESS_APP + GET_OPEN}, dangling=("src/routes/x.js",))
        self.assertEqual([f for r, f in hits if r == MW], ["src/app.js"])
        self.assertIn("src/routes/x.js", str(cov[MW_CONTROL]))
