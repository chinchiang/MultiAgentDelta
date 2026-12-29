"""G3 semgrep 跨檔啟用 RLS 後處理過濾（#635，scripts/sarif_gate.py filter_crossfile_rls）。"""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sarif_gate  # noqa: E402
from vibesec_policy import Policy  # noqa: E402

RULE = "config.semgrep.vibesec.g4.supabase-table-without-rls"


def _res(uri: str, start_line: int = 1, rule: str = RULE) -> dict:
    return {
        "ruleId": rule,
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": start_line}}}],
    }


def _sarif(*results: dict) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": list(results)}]}


class CrossfileRlsFilterTests(unittest.TestCase):
    def _derive_g3(self, target: pathlib.Path, semgrep_results: list[dict]) -> dict:
        pol = sarif_gate.load_context(Policy(ROOT, risk_tier="L3"))
        with tempfile.TemporaryDirectory() as d:
            D = pathlib.Path(d)
            empty = _sarif()
            tools = {}
            for name, doc in (("semgrep", _sarif(*semgrep_results)), ("checkov", empty), ("trivy", empty)):
                p = D / f"{name}.sarif"
                p.write_text(json.dumps(doc), encoding="utf-8")
                tools[name] = p
            return sarif_gate.derive("G3", tools, None, pol, pol["policy"].for_project(ROOT, scope="diff"), target_root=target)

    def test_crossfile_enable_in_later_migration_is_filtered_out(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            mig = repo / "supabase/migrations"
            mig.mkdir(parents=True)
            (mig / "20240101_create.sql").write_text("create table public.notes (id bigint primary key);\n", encoding="utf-8")
            (mig / "20240102_rls.sql").write_text("alter table public.notes enable row level security;\n", encoding="utf-8")
            g = self._derive_g3(repo, [_res("supabase/migrations/20240101_create.sql", 1)])
            self.assertEqual(g["status"], "pass")
            self.assertEqual(g["findings_count"]["blocking"], 0)

    def test_enable_before_create_is_not_filtered_out(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            mig = repo / "supabase/migrations"
            mig.mkdir(parents=True)
            (mig / "20240101_rls.sql").write_text("alter table public.notes enable row level security;\n", encoding="utf-8")
            (mig / "20240102_create.sql").write_text("create table public.notes (id bigint primary key);\n", encoding="utf-8")
            g = self._derive_g3(repo, [_res("supabase/migrations/20240102_create.sql", 1)])
            self.assertEqual(g["status"], "fail")
            self.assertEqual(g["findings_count"]["blocking"], 1)

    def test_commented_out_enable_is_not_filtered_out(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            mig = repo / "supabase/migrations"
            mig.mkdir(parents=True)
            (mig / "20240101_create.sql").write_text("create table public.notes (id bigint);\n", encoding="utf-8")
            (mig / "20240102_rls.sql").write_text("-- alter table public.notes enable row level security;\n", encoding="utf-8")
            g = self._derive_g3(repo, [_res("supabase/migrations/20240101_create.sql", 1)])
            self.assertEqual(g["status"], "fail")
            self.assertEqual(g["findings_count"]["blocking"], 1)

    def test_partial_enable_keeps_only_unprotected_table(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            mig = repo / "supabase/migrations"
            mig.mkdir(parents=True)
            (mig / "20240101_create.sql").write_text(
                "create table public.notes (id bigint);\ncreate table public.secrets (id bigint);\n",
                encoding="utf-8",
            )
            (mig / "20240102_rls.sql").write_text("alter table public.notes enable row level security;\n", encoding="utf-8")
            g = self._derive_g3(repo, [
                _res("supabase/migrations/20240101_create.sql", 1),
                _res("supabase/migrations/20240101_create.sql", 2),
            ])
            self.assertEqual(g["status"], "fail")
            self.assertEqual(g["findings_count"]["blocking"], 1)

    def test_missing_target_or_unreadable_migration_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d)
            mig = repo / "supabase/migrations"
            mig.mkdir(parents=True)
            (mig / "20240101_create.sql").write_text("create table public.notes (id bigint);\n", encoding="utf-8")
            (mig / "20240102_rls.sql").write_bytes(b"\xff\xfe\x00invalid utf-8")
            g = self._derive_g3(repo, [_res("supabase/migrations/20240101_create.sql", 1)])
            self.assertEqual(g["status"], "fail")
            self.assertEqual(g["findings_count"]["blocking"], 1)


if __name__ == "__main__":
    unittest.main()
