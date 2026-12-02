"""garak 設定（scripts/garak_config.py）依受測服務宣告的 llm.chat 產生（#320 PR 2）。"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import g5_target_profile as tp  # noqa: E402
import garak_config as gc  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
TPL = (REPO / "config/garak/vibesec.probes.yaml").read_text(encoding="utf-8")
LAB_CHAT = tp.resolve_chat(REPO, "http://127.0.0.1:8000")


def rest(text: str) -> dict:
    return yaml.safe_load(text)["plugins"]["generators"]["rest"]["RestGenerator"]


class RenderTests(unittest.TestCase):
    def test_lab_declaration_reproduces_the_template(self):
        out = gc.render(TPL, "http://127.0.0.1:8000", LAB_CHAT)
        got, before = rest(out), rest(TPL)
        self.assertEqual(got["uri"], "http://127.0.0.1:8000/chat")
        self.assertEqual(got["method"], "post")
        self.assertEqual(got["req_template_json_object"], {"message": "$INPUT", "context": ""})
        self.assertEqual(got["response_json_field"], "reply")
        # 其餘設定不變
        for key in set(before) - {"uri"}:
            self.assertEqual(got[key], before[key], key)
        full_before, full_after = yaml.safe_load(TPL), yaml.safe_load(out)
        full_before["plugins"]["generators"]["rest"]["RestGenerator"]["uri"] = got["uri"]
        self.assertEqual(full_after, full_before)

    def test_declared_chat_drives_uri_method_body_and_response_field(self):
        custom = tp.LlmChat(path="/v1/assistant", method="PUT", prompt_field="input", response_field="data.text",
                            context_field="doc", session_field="sid")
        got = rest(gc.render(TPL, "https://staging.acme.test/", custom))
        self.assertEqual(got["uri"], "https://staging.acme.test/v1/assistant")
        self.assertEqual(got["method"], "put")
        self.assertEqual(got["req_template_json_object"], {"input": "$INPUT", "doc": ""})
        self.assertEqual(got["response_json_field"], "$.data.text")
        no_ctx = tp.LlmChat(path="/c", method="POST", prompt_field="q", response_field="a")
        self.assertEqual(rest(gc.render(TPL, "http://127.0.0.1:8000", no_ctx))["req_template_json_object"], {"q": "$INPUT"})

    def test_special_characters_in_target_survive(self):
        for target in ("https://staging.example.com/app?a=1&b=2", "https://staging.example.com/#frag",
                       'https://staging.example.com/a"b\\c'):
            with self.subTest(target=target):
                self.assertEqual(rest(gc.render(TPL, target, LAB_CHAT))["uri"], target.rstrip("/") + "/chat")

    def test_invalid_template_or_target_is_rejected(self):
        bad_templates = {
            "placeholder_changed": TPL.replace(gc.PLACEHOLDER, '"http://localhost:9000/chat"'),
            "placeholder_twice": TPL + f"\n# {gc.PLACEHOLDER}\n",
            "body_not_lab_shape": TPL.replace('message: "$INPUT"', 'prompt: "$INPUT"'),
            "response_field_changed": TPL.replace('response_json_field: "reply"', 'response_json_field: "answer"'),
        }
        for label, tpl in bad_templates.items():
            with self.subTest(case=label), self.assertRaises(ValueError):
                gc.render(tpl, "https://staging.example.com", LAB_CHAT)
        for target in ("", "ftp://x", "staging.example.com", "https://", "https://x\nuri: http://evil"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                gc.render(TPL, target, LAB_CHAT)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        with contextlib.redirect_stderr(io.StringIO()):
            return gc.main(["garak_config.py", *args])

    def test_exit_codes_and_skips_file(self):
        with tempfile.TemporaryDirectory() as d, tree_copy("mode: shadow") as root:
            out, skips = pathlib.Path(d, "g.yaml"), pathlib.Path(d, "skips.json")
            common = ("--root", str(root), "--template", str(REPO / "config/garak/vibesec.probes.yaml"),
                      "--out", str(out), "--skips", str(skips))
            self.assertEqual(self.run_cli(*common, "--target", "http://127.0.0.1:8000"), 0)
            self.assertEqual(rest(out.read_text(encoding="utf-8"))["uri"], "http://127.0.0.1:8000/chat")
            data = json.loads(skips.read_text(encoding="utf-8"))
            self.assertEqual((data["status"], data["layer"]), ("rendered", "garak"))

            self.assertEqual(self.run_cli(*common, "--target", "http://localhost:8000"), 3)
            self.assertFalse(out.exists())
            data = json.loads(skips.read_text(encoding="utf-8"))
            self.assertEqual((data["status"], data["layer"]), ("undeclared", "garak"))
            self.assertIn("未宣告", data["reason"])

            (root / tp.PROFILE_REL).write_text("targets: [", encoding="utf-8")
            out.write_text("stale", encoding="utf-8")
            self.assertEqual(self.run_cli(*common, "--target", "http://127.0.0.1:8000"), 2)
            self.assertFalse(out.exists())
            self.assertEqual(json.loads(skips.read_text(encoding="utf-8"))["status"], "invalid")

    def test_bad_arguments(self):
        self.assertEqual(self.run_cli("--bogus"), 2)


if __name__ == "__main__":
    unittest.main()
