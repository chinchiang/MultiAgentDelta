"""G0 的 agent 訊號與 G4 的 allow-list lint 用同一組程式碼副檔名（#602）。

g0_threat_model 的 tool 訊號註明「範圍同 g4_static 的 allow-list lint」，以前兩者都寫死 .py／.ts／.js：
在 agent.mjs、agent.tsx 註冊工具的專案，威脅模型自稱沒有 agent 時 G0 比對不出矛盾。
"""
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import agent_signals  # noqa: E402
import g0_threat_model  # noqa: E402

# fixture 在執行時組出來：G4 會掃本 repo，本檔原文不得讓本 repo 命中自己（同 g0_threat_model 的 selftest）
REGISTER = "server." + "registerTool(\n  \"lookup_order\",\n  { inputSchema: {} },\n  async () => ({})\n);\n"


class G0ToolSignalUsesTheAgentCodeExtensions(unittest.TestCase):
    def test_dynamic_go_registration_keeps_location(self):
        for prefix in ("", 'mcp.' + 'NewTool("lookup", opts)'):
            with self.subTest(prefix), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                (root / "tool.go").write_text(prefix + "\nmcp." + "NewTool(name, opts)", encoding="utf-8")
                signals, problems = g0_threat_model.tree_agent_signals(root, {})
                self.assertEqual(bool(signals["tool"]), bool(prefix))
                self.assertIn("tool.go:2", " ".join(problems))

    def test_the_tool_extensions_are_the_shared_ones(self):
        self.assertEqual(tuple(g0_threat_model.TOOL_EXTS), tuple(agent_signals.AGENT_CODE_EXTS))

    def test_a_tool_registered_in_every_js_flavour_is_an_agent_signal(self):
        sdk, problem = g0_threat_model.load_sdk_list()
        self.assertIsNone(problem)
        for ext in (".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"):
            with self.subTest(ext), tempfile.TemporaryDirectory() as d:
                (pathlib.Path(d) / f"agent{ext}").write_text(REGISTER, encoding="utf-8")
                signals, problems = g0_threat_model.tree_agent_signals(pathlib.Path(d), sdk)
                self.assertEqual(problems, [])
                self.assertTrue(signals["tool"], f"agent{ext} 的工具註冊不是 agent 訊號")


if __name__ == "__main__":
    unittest.main()
