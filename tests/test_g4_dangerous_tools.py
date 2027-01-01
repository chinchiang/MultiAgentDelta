"""#346：G4 高危工具設定檔（config/policy/dangerous-tools.json）單元／突變測試。"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g4_static  # noqa: E402
from vibesec_policy import temp_policy_root


def _scan_dir(proj: pathlib.Path, out: pathlib.Path, policy=ROOT) -> tuple[dict, dict]:
    old = os.getcwd()
    try:
        os.chdir(proj)
        try:
            g4_static.scan(None, out, policy)
        except SystemExit:
            pass
    finally:
        os.chdir(old)
    gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
    return gate, sarif


class G4DangerousToolsTest(unittest.TestCase):
    def test_go_tool_registration(self):
        with tempfile.TemporaryDirectory() as d, temp_policy_root() as policy:
            root = pathlib.Path(d)
            (policy / g4_static.DANGEROUS_TOOLS_REL).write_text(json.dumps({
                "version": 1, "categories": {"test": ["run_raw_sql", "exec_shell"]}}), encoding="utf-8")
            for name, expected in (("run_raw_sql", True), ("exec_shell", True), ("lookup_order", False)):
                with self.subTest(name=name):
                    (root / "main.go").write_text(f's.AddTool(mcp.NewTool("{name}", opts), handler)', encoding="utf-8")
                    _, sarif = _scan_dir(root, root / "reports", policy)
                    hits = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "vibesec.g4.agent-tool-overexposure"]
                    self.assertEqual(bool(hits), expected)

    def test_load_dangerous_tools_accepts_repo_config_and_rejects_broken(self):
        pat, err = g4_static.load_dangerous_tools(ROOT)
        self.assertIsNone(err)
        self.assertIsNotNone(pat)
        for risky in ("delete_user", "execute_sql", "run_raw_sql", "exec_shell", "drop_table", "write_file"):
            self.assertTrue(pat.search(risky), risky)
        for safe in ("search_docs", "get_weather", "list_todos"):
            self.assertFalse(pat.search(safe), safe)

        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            self.assertIsNone(g4_static.load_dangerous_tools(tmp)[0])
            (tmp / "config/policy").mkdir(parents=True)
            cfg = tmp / g4_static.DANGEROUS_TOOLS_REL
            for bad in ("{bad json", json.dumps({"version": 2, "categories": {"a": ["x"]}}),
                        json.dumps({"version": 1, "categories": {}}),
                        json.dumps({"version": 1, "categories": {"a": ["[unclosed"]}})):
                cfg.write_text(bad, encoding="utf-8")
                self.assertIsNone(g4_static.load_dangerous_tools(tmp)[0], bad)

    def test_extended_patterns_detected_across_py_and_tsx(self):
        # 執行期組字串，避免本測試檔觸發本 repo 自己的 G4 掃描
        tsx_src = "const tools = { exec_" + "shell: to" + "ol({ execute: async () => {} }) };\n"
        py_src = "@to" + "ol\ndef run_raw_" + "sql(q):\n    pass\n"
        for fname, src in (("agent.tsx", tsx_src), ("agent.py", py_src)):
            with self.subTest(fname=fname), tempfile.TemporaryDirectory() as d:
                proj, out = pathlib.Path(d) / "proj", pathlib.Path(d) / "out"
                proj.mkdir(); out.mkdir()
                (proj / fname).write_text(src, encoding="utf-8")
                gate, sarif = _scan_dir(proj, out)
                rules = [r["ruleId"] for r in sarif["runs"][0]["results"]]
                self.assertIn("vibesec.g4.agent-tool-overexposure", rules)
                cov = {c["control_id"]: c["state"] for c in gate["coverage"]}
                self.assertEqual(cov["VS-G4-AGENT-TOOL-ALLOWLIST"], "fail")

    def test_safe_tool_in_tsx_passes(self):
        tsx_src = "const tools = { search_docs: to" + "ol({ execute: async () => {} }) };\n"
        with tempfile.TemporaryDirectory() as d:
            proj, out = pathlib.Path(d) / "proj", pathlib.Path(d) / "out"
            proj.mkdir(); out.mkdir()
            (proj / "agent.tsx").write_text(tsx_src, encoding="utf-8")
            gate, sarif = _scan_dir(proj, out)
            rules = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertNotIn("vibesec.g4.agent-tool-overexposure", rules)
            cov = {c["control_id"]: c["state"] for c in gate["coverage"]}
            self.assertEqual(cov["VS-G4-AGENT-TOOL-ALLOWLIST"], "pass")

    def test_missing_config_marks_allowlist_control_untested(self):
        """突變測試：config/policy/dangerous-tools.json 缺席 → VS-G4-AGENT-TOOL-ALLOWLIST 必須 untested。"""
        py_src = "@to" + "ol\ndef exec_" + "shell(cmd):\n    pass\n"
        with tempfile.TemporaryDirectory() as d:
            proj, out = pathlib.Path(d) / "proj", pathlib.Path(d) / "out"
            proj.mkdir(); out.mkdir()
            (proj / "agent.py").write_text(py_src, encoding="utf-8")
            with mock.patch.object(g4_static, "load_dangerous_tools", return_value=(None, "測試：缺設定檔")):
                gate, _ = _scan_dir(proj, out)
            cov = {c["control_id"]: c["state"] for c in gate["coverage"]}
            self.assertEqual(cov["VS-G4-AGENT-TOOL-ALLOWLIST"], "untested")

    def test_custom_config_changes_detection(self):
        """突變測試：替換設定檔樣式後，原本安全的工具名會被偵測。"""
        py_src = "@to" + "ol\ndef custom_danger_op():\n    pass\n"
        with tempfile.TemporaryDirectory() as d:
            proj, out = pathlib.Path(d) / "proj", pathlib.Path(d) / "out"
            fake_root = pathlib.Path(d) / "policy"
            proj.mkdir(); out.mkdir(); (fake_root / "config/policy").mkdir(parents=True)
            (fake_root / g4_static.DANGEROUS_TOOLS_REL).write_text(
                json.dumps({"version": 1, "categories": {"custom": ["custom_danger_op"]}}), encoding="utf-8")
            (proj / "agent.py").write_text(py_src, encoding="utf-8")
            custom_pat = g4_static.load_dangerous_tools(fake_root)
            with mock.patch.object(g4_static, "load_dangerous_tools", return_value=custom_pat):
                _, sarif = _scan_dir(proj, out)
            rules = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertIn("vibesec.g4.agent-tool-overexposure", rules)


if __name__ == "__main__":
    unittest.main()
