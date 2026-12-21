"""合併前審查找到的放寬與 fail-open（#574、#575、#580、#581、#588 的後續）。

共同原則：豁免條件不能成為藏東西的地方。看不懂的寫法照原文判定（變嚴），不是當成沒事。"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import agent_signals  # noqa: E402
import g1_manifests as gm  # noqa: E402
import g4_static  # noqa: E402
from test_g4_static_rules import NO_RLS, RLS_CONTROL, RLS_OFF, scan  # noqa: E402

AT = "@"   # 與 test_g4_static_rules 相同：不讓本檔自己成為 Supabase／MCP 訊號
ENABLED = "create table public.ok (id int);\nalter table public.ok enable row level security;\n"


class SqlCommentStrippingCannotHideStatements(unittest.TestCase):
    """#588：去註解只用來排除真的註解；dollar-quoted 字串、反斜線跳脫讓字串邊界有歧義時，照原文判定。"""
    REL = "supabase/migrations/001.sql"

    def hits(self, sql: str) -> list[str]:
        return sorted(rule for rule, _ in scan({self.REL: sql})[0])

    def test_dollar_quoted_string_does_not_start_a_comment(self):
        self.assertEqual(self.hits(ENABLED + "select $$ -- $$; alter table public.ok disable row level security;\n"), [RLS_OFF])
        self.assertEqual(self.hits(ENABLED + "select $x$ -- $x$; create table public.secrets (id int);\n"), [NO_RLS])
        self.assertEqual(self.hits(ENABLED + "select $$ /* $$; alter table public.ok disable row level security; select $$ */ $$;\n"),
                         [RLS_OFF])

    def test_backslash_escaped_quote_does_not_swallow_statements(self):
        # E'\'' 是一個單引號字元的字串；不認反斜線的切法會把後面的敘述當成字串內容
        sql = ENABLED + "select E'\\''; alter table public.ok disable row level security; select '--';\n"
        self.assertEqual(self.hits(sql), [RLS_OFF])
        sql = ENABLED + "select E'\\' -- '; create table public.secrets (id int);\n"
        self.assertEqual(self.hits(sql), [NO_RLS])

    def test_reviewers_combined_input_is_reported(self):
        sql = (ENABLED + "select $$ -- $$; /* -- */ alter table public.ok disable row level security;\n"
               "select $$ -- $$; /* -- */ create table public.secrets (id int, token text);\n")
        self.assertEqual(self.hits(sql), sorted([NO_RLS, RLS_OFF]))

    def test_an_enable_inside_a_dollar_quoted_body_is_not_trusted_blindly(self):
        # 歧義時 enable 仍只看去註解後的內容：註解裡的 enable 不因為檔案有 $$ 就算數
        sql = "create table notes (id int);\nselect $$x$$;\n-- alter table notes enable row level security;\n"
        self.assertEqual(self.hits(sql), [NO_RLS])

    def test_dollar_inside_an_identifier_does_not_open_a_string(self):
        # a$$ 是識別字：後面的 -- 是真的註解，裡面的 enable 不算數
        sql = "create table notes (id int);\nselect 1 as a$$; -- alter table notes enable row level security; $$\n"
        self.assertEqual(self.hits(sql), [NO_RLS])

    def test_plain_comments_are_still_ignored_when_nothing_is_ambiguous(self):
        self.assertEqual(self.hits(ENABLED + "-- create table old (id int);\n/* alter table public.ok disable row level security; */\n"), [])

    def test_sql_code_keeps_dollar_quoted_bodies(self):
        self.assertIn("disable", g4_static.sql_code("select $$ -- $$; alter table t disable row level security;"))
        self.assertIn("-- kept", g4_static.sql_code("select $fn$ -- kept\n$fn$; -- gone"))
        self.assertNotIn("gone", g4_static.sql_code("select $fn$ -- kept\n$fn$; -- gone"))
        self.assertIn("$1", g4_static.sql_code("select $1, $2 -- x"))


@unittest.skipUnless(shutil.which("semgrep"), "本機沒有 semgrep")
class SemgrepRlsCommentExclusionIsLineStartOnly(unittest.TestCase):
    """semgrep 的 RLS 規則：只有整行是 -- 註解的才不算敘述；行中出現 -- 不能把後面的 disable／create table 藏起來。"""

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

    def test_marker_earlier_on_the_line_does_not_hide_the_statement(self):
        self.assertEqual(self.rules(ENABLED + "select $$ -- $$; /* -- */ alter table public.ok disable row level security;\n"),
                         ["supabase-rls-disabled"])
        self.assertEqual(self.rules(ENABLED + "/* -- */ alter table public.ok disable row level security;\n"), ["supabase-rls-disabled"])
        self.assertEqual(self.rules(ENABLED + "select $$ -- $$; /* -- */ create table public.secrets (id int);\n"),
                         ["supabase-table-without-rls"])

    def test_whole_line_comments_are_still_ignored(self):
        self.assertEqual(self.rules(ENABLED + "  -- alter table public.ok disable row level security\n  -- create table old (id int)\n"), [])


class SupabaseSignalsCoverCommonSetups(unittest.TestCase):
    """#574：Supabase 專案的 migration 放在別的目錄時，靠樹層級的訊號認出來；常見寫法漏認就是把 blocking 檢查關掉。"""
    SQL = {"db/migrations/001.sql": "create table notes (id int);\n"}

    def check(self, extra: dict):
        hits, cov = scan({**self.SQL, **extra})
        self.assertEqual([r for r, _ in hits], [NO_RLS], extra)
        self.assertEqual(cov[RLS_CONTROL]["state"], "fail")

    def test_deno_and_cdn_imports(self):
        self.check({"functions/a.ts": 'import { createClient } from "npm:' + AT + 'supabase/supabase-js@2";\n'})
        self.check({"functions/a.ts": 'import { createClient } from "https://esm.sh/' + AT + 'supabase/supabase-js";\n'})
        self.check({"deno.json": '{"imports": {"supabase": "jsr:' + AT + 'supabase/supabase-js@2"}}\n'})

    def test_component_files(self):
        for name in ("src/App.vue", "src/routes/+page.svelte", "src/pages/index.astro", "src/lib/db.mts"):
            with self.subTest(name):
                self.check({name: '<script>\nimport { createClient } from "' + AT + 'supabase/supabase-js";\n</script>\n'})

    def test_python_manifests(self):
        self.check({"requirements/base.txt": "supabase==2.4.0\n"})
        self.check({"setup.cfg": "[options]\ninstall_requires =\n    supabase>=2\n"})
        self.check({"uv.lock": '[[package]]\nname = "supabase"\nversion = "2.4.0"\n'})

    def test_env_files(self):
        self.check({".env.example": "SUPABASE_URL=https://abc.supabase.co\n"})

    def test_unrelated_projects_stay_not_applicable(self):
        hits, cov = scan({**self.SQL, "src/App.vue": "<script>\nimport x from 'vue';\n</script>\n",
                          "requirements/base.txt": "django==5.0\nsupabase-like-name-not==1\n".replace("supabase-like-name-not", "notsupabase"),
                          ".env.example": "DATABASE_URL=postgres://localhost/app\n"})
        self.assertEqual(hits, [])
        self.assertEqual(cov[RLS_CONTROL]["state"], "not_applicable")


class LocalArchivesInRequirements(unittest.TestCase):
    """#580：pip 能裝的本機封存檔格式都記為無法驗證，URL 片段不影響判定。"""

    def test_other_archive_formats_and_fragments(self):
        for req in ("vendor/evil-1.0.tar.xz", "./vendor/evil-1.0.tar.xz", "vendor/evil-1.0.tbz", "vendor/evil-1.0.tar",
                    "vendor/evil-1.0.txz", "vendor/evil-1.0.tar.lzma", "vendor/evil-1.0.tar.gz#egg=x",
                    "vendor/evil-1.0.whl#sha256=abc", "evil-1.0.tar.Z"):
            with self.subTest(req):
                self.assertIs(gm.pep508(req), False)

    def test_directories_and_names_are_unchanged(self):
        self.assertIsNone(gm.pep508("./vendor/mylib"))
        self.assertEqual(gm.pep508("tar>=1"), ("tar", None))
        self.assertEqual(gm.pep508("requests==2.31.0  # tar.gz"), ("requests", "2.31.0"))


class ToolExtractionIsNotQuadratic(unittest.TestCase):
    """#575：大型資料檔不能把 G4 靜態檢查拖到逾時（逾時 → 沒有 gate JSON → G4 incomplete）。"""

    def test_many_quoted_names(self):
        body = "server.tool('a', f)\n" + "".join('{"name": "item%d", "value": %d},\n' % (i, i) for i in range(20000))
        t = time.monotonic()
        agent_signals.tool_names(body)
        self.assertLess(time.monotonic() - t, 8)

    def test_many_blank_lines(self):
        body = "\n" * 80000 + "x = 1\n"
        t = time.monotonic()
        agent_signals.MCP_CTX.search(body)
        self.assertLess(time.monotonic() - t, 3)

    def test_function_value_is_still_recognised(self):
        body = '[{"type": "function",\n  "function":\n    {"name": "delete_user", "description": "x"}}]\n'
        self.assertIn("delete_user", [n for n, _ in agent_signals.tool_names("tools = []\n" + body)])


class JoinerExemptionNeedsVisibleNeighbours(unittest.TestCase):
    """#588：ZWNJ 前後要是看得見的字母；U+061C（ALM）本身不可見，不能當鄰字。"""

    def test_arabic_letter_mark_is_not_a_letter(self):
        self.assertEqual(len(g4_static.invisible_hits("\u061c\u200c\u061c")), 1)
        self.assertEqual(g4_static.invisible_hits("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"), [])


@unittest.skipUnless(shutil.which("semgrep"), "本機沒有 semgrep")
class JwtDecodeFieldChecksStayReported(unittest.TestCase):
    """#581：不驗簽的解碼結果，除了 exp／iat 等時間與簽發資訊外，任何欄位的判斷都照舊回報（blocking 規則不收窄成白名單）。"""

    def lines(self, ts: str) -> list[int]:
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "a.ts").write_text(ts, encoding="utf-8")
            p = subprocess.run(["semgrep", "--config", str(ROOT / "config/semgrep/vibesec-rules.yaml"), "--json", "--quiet",
                                "--metrics=off", "--disable-version-check", "."], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=300,
                               env={**os.environ, "PYTHONUTF8": "1"})
            self.assertIn(p.returncode, (0, 1), p.stderr[-300:])
            data = json.loads(p.stdout)
        self.assertEqual(data.get("errors"), [])
        return sorted({r["start"]["line"] for r in data["results"] if r["check_id"].endswith("jwt-alg-none-js")})

    def test_non_role_fields_are_reported(self):
        ts = ("function f(tok) {\n  const u = jwt.decode(tok);\n"
              "  if (u.isOwner) { a(); }\n  if (u.internal) { b(); }\n  if (u.email_verified) { c(); }\n"
              "  if (u.tenant === t) { d(); }\n  if (u.role === 'admin') { e(); }\n}\n")
        self.assertEqual(self.lines(ts), [3, 4, 5, 6, 7])

    def test_expiry_and_issuer_checks_are_not(self):
        ts = ("function f(tok) {\n  const p = jwt.decode(tok);\n"
              "  if (p.exp) { return p.exp * 1000 < Date.now(); }\n  if (p.iat > 0) { g(); }\n  if (p.iss) { h(); }\n}\n")
        self.assertEqual(self.lines(ts), [])


if __name__ == "__main__":
    unittest.main()
