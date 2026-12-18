"""G4 靜態檢查（scripts/g4_static.py）的規則行為：以命令列對暫存的受測樹執行，讀 SARIF 與 gate JSON。

CLI 合約（參數、退出碼、政策讀不到）在 g4_static.py 的 selftest；這裡只測規則的判定。
"""
import json
import pathlib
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


if __name__ == "__main__":
    unittest.main()
