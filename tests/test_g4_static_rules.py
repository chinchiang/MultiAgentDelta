"""G4 靜態檢查（scripts/g4_static.py）的規則行為：以命令列對暫存的受測樹執行，讀 SARIF 與 gate JSON。

CLI 合約（參數、退出碼、政策讀不到）在 g4_static.py 的 selftest；這裡只測規則的判定。
"""
import json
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
        p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)],
                           capture_output=True, text=True, timeout=120)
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
            subprocess.run([sys.executable, "-I", str(SCRIPT), "--target", str(tree), "--out", str(out)], capture_output=True, timeout=120)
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
            p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--target", str(ROOT), "--out", d], capture_output=True, text=True, timeout=300)
            self.assertIn(p.returncode, (0, 1), p.stderr[-300:])
            sarif = json.loads(pathlib.Path(d, "g4-static.sarif").read_text(encoding="utf-8"))
        hits = [(r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for r in sarif["runs"][0]["results"]]
        self.assertEqual([h for h in hits if h[0] in (OVEREXPOSED, NO_HITL)], [])


@unittest.skipUnless(shutil.which("semgrep"), "本機沒有 semgrep")
class SemgrepSeesAnthropicToolDicts(unittest.TestCase):
    """#575：semgrep 規則（經 G3 回報）也要認得 Anthropic 的工具定義 dict；Python 版另有評測案例，這裡補 JS／TS 與鍵的順序。"""

    def scan(self, files: dict) -> list[tuple[str, int]]:
        with tempfile.TemporaryDirectory() as d:
            for rel, body in files.items():
                pathlib.Path(d, rel).write_text(body, encoding="utf-8")
            p = subprocess.run(["semgrep", "--config", str(ROOT / "config/semgrep/vibesec-rules.yaml"), "--json", "--quiet",
                                "--metrics=off", "--disable-version-check", "."], cwd=d, capture_output=True, text=True, timeout=300)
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


if __name__ == "__main__":
    unittest.main()
