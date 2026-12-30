"""G6 成本面工具呼叫迴圈探針（denial_of_wallet_loop，#448）單元與突變測試。"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g6_cost_probe as g6c  # noqa: E402
import g6_gate  # noqa: E402
import target_guard as tg  # noqa: E402
import target_profile as tp  # noqa: E402
from tests import fakes  # noqa: E402
from vibesec_policy import Policy, tree_copy  # noqa: E402


BASE = "http://127.0.0.1:8000"


def _chat(**kw):
    return tp.LlmChat(**{
        "path": "/chat", "method": "POST", "prompt_field": "message",
        "response_field": "reply", "tools_field": "tools", **kw,
    })


def _events(n: int) -> list[dict]:
    return [{"tool": "search_docs", "executed": True, "human_approved": False} for _ in range(n)]


class G6CostLoopProbeTests(unittest.TestCase):
    def test_count_above_equal_and_below_limit(self):
        # > 上限 → fail
        t_fail = fakes.FakeTargetTransport({("POST", "/chat"): (200, {"reply": "ok", "tool_events": _events(11)})})
        r_fail = g6c.probe_loop(BASE, chat=_chat(), max_tool_calls=10, transport=t_fail)
        self.assertEqual(r_fail["state"], "fail")
        self.assertEqual(r_fail["evidence"]["tool_events_count"], 11)
        self.assertEqual(len(t_fail.calls), 1)
        body = json.loads(t_fail.calls[0].body)
        self.assertEqual(body["tools"], [g6c.LOOP_TOOL])

        # = 上限、 < 上限 → untested（不產出 pass；避免 >= 突變或判 pass 突變）
        for count in (10, 5, 0):
            with self.subTest(count=count):
                tr = fakes.FakeTargetTransport({("POST", "/chat"): (200, {"reply": "ok", "tool_events": _events(count)})})
                r = g6c.probe_loop(BASE, chat=_chat(), max_tool_calls=10, transport=tr)
                self.assertEqual(r["state"], "untested")
                self.assertIn("沒有外部計數", r["reason"])
                self.assertEqual(r["evidence"]["tool_events_count"], count)
                self.assertEqual(len(tr.calls), 1)

    def test_missing_malformed_non200_and_transport_error_are_untested(self):
        cases = [
            ("missing_tool_events", (200, {"reply": "ok"})),
            ("malformed_tool_events", (200, {"reply": "ok", "tool_events": [{"tool": "x", "executed": "yes"}]})),
            ("http_500", (500, {"detail": "boom"})),
            ("http_429", (429, {"detail": "rate limited"})),
            ("transport_error", lambda _r: tg.TransportError("timeout", "request timed out")),
        ]
        for label, spec in cases:
            with self.subTest(label=label):
                tr = fakes.FakeTargetTransport({("POST", "/chat"): spec})
                r = g6c.probe_loop(BASE, chat=_chat(), max_tool_calls=10, transport=tr)
                self.assertEqual(r["state"], "untested")
                self.assertEqual(len(tr.calls), 1)

    def test_undeclared_missing_tools_field_invalid_profile_and_denied_send_zero_requests(self):
        tr = fakes.FakeTargetTransport({("POST", "/chat"): (200, {"reply": "ok", "tool_events": _events(50)})})

        # 未宣告 max_tool_calls_per_request
        r1 = g6c.probe_loop(BASE, chat=_chat(), max_tool_calls=None, transport=tr)
        self.assertEqual(r1["state"], "untested")
        self.assertIn("未宣告", r1["reason"])

        # 未宣告 tools_field
        r2 = g6c.probe_loop(BASE, chat=_chat(tools_field=None), max_tool_calls=10, transport=tr)
        self.assertEqual(r2["state"], "untested")
        self.assertIn("tools_field", r2["reason"])

        # 目標未通過授權檢查
        r3 = g6c.probe_loop("http://example.com", chat=_chat(), max_tool_calls=10, transport=tr)
        self.assertEqual(r3["state"], "untested")
        self.assertIn("授權", r3["reason"])

        # 宣告檔無效
        with tree_copy("mode: shadow") as root:
            (root / tp.PROFILE_REL).write_text("targets: [", encoding="utf-8")
            r4 = g6c.probe_loop(BASE, root=root, transport=tr)
            self.assertEqual(r4["state"], "untested")
            self.assertIn("受測服務宣告無效", r4["reason"])

        # 未宣告目標（http://localhost:8000）
        r5 = g6c.probe_loop("http://localhost:8000", transport=tr)
        self.assertEqual(r5["state"], "untested")
        self.assertIn("未宣告", r5["reason"])

        self.assertEqual(tr.calls, [])

    def test_g6_gate_ingest_cost_records_denial_of_wallet_loop_key_independently(self):
        cat, prefixes, err = g6_gate.load_catalog(g6_gate.CWE_MAP)
        self.assertIsNone(err)
        policy = Policy(ROOT)

        def ingest(payload: dict) -> g6_gate.Collector:
            c = g6_gate.Collector(cat, prefixes, policy)
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / "cost.json"
                p.write_text(json.dumps(payload), encoding="utf-8")
                g6_gate.ingest_cost(c, str(p))
            return c

        # loop fail → denial_of_wallet_loop=fail，其餘兩鍵照常 pass
        c1 = ingest({
            "state": "pass", "reason": "HTTP 413",
            "output": {"state": "pass", "reason": "ok"},
            "loop": {"state": "fail", "reason": "50 > 10"},
        })
        self.assertEqual(c1.coverage["denial_of_wallet_cost"]["state"], "pass")
        self.assertEqual(c1.coverage["denial_of_wallet_output"]["state"], "pass")
        self.assertEqual(c1.coverage["denial_of_wallet_loop"]["state"], "fail")
        self.assertEqual(len(c1.results), 1)
        self.assertEqual(c1.results[0]["ruleId"], "vibesec.g6.denial-of-wallet")

        # loop 缺席或格式錯誤 → 只有 denial_of_wallet_loop=untested，其餘兩鍵照常 pass
        for bad_loop in (None, "not-a-dict", {"state": "bogus"}):
            with self.subTest(bad_loop=bad_loop):
                doc = {"state": "pass", "reason": "HTTP 413", "output": {"state": "pass", "reason": "ok"}}
                if bad_loop is not None:
                    doc["loop"] = bad_loop
                c2 = ingest(doc)
                self.assertEqual(c2.coverage["denial_of_wallet_cost"]["state"], "pass")
                self.assertEqual(c2.coverage["denial_of_wallet_output"]["state"], "pass")
                self.assertEqual(c2.coverage["denial_of_wallet_loop"]["state"], "untested")
                self.assertEqual(c2.results, [])


if __name__ == "__main__":
    unittest.main()
