"""G6 成本探針（scripts/g6_cost_probe.py）遷移至共用授權傳輸測試。 / G6 cost probe tests."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import target_profile as tp  # noqa: E402
import g6_cost_probe  # noqa: E402
import target_guard as tg  # noqa: E402
from tests import fakes  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402


def chat(path="/chat", **kw):
    return tp.LlmChat(**{"path": path, "method": "POST", "prompt_field": "message", "response_field": "reply", **kw})


class G6CostProbeTests(unittest.TestCase):
    BASE = "http://127.0.0.1:8000"

    def test_cost_probe_status_matrix_and_never_stores_echoed_input(self):
        cases = (
            ("reject_413", (413, b'{"detail":"too long"}'), "pass"),
            # #555：429 只代表速率限制（可能是先跑的 G5 rate_limit 觸發的），證明不了輸入有上限；與輸出面一致
            ("rate_limited_429", (429, b'{"detail":"rate limit"}'), "untested"),
            ("accept_200", (200, b'{"reply":"AAAAAAAA"}'), "fail"),
            ("truncated_200", tg.HttpResponse(status=200, body=b'{"reply":"AAAAAAAA"', truncated=True), "fail"),
            # #357：自報的 usage 不能讓結果變好；只有自報、沒有外部量測能證明輸入成本有上限 → untested
            ("usage_ok", (200, b'{"reply":"ok","usage":{"input_tokens":4000,"output_tokens":100}}'), "untested"),
            ("usage_big", (200, b'{"reply":"ok","usage":{"total_tokens":60000}}'), "fail"),
            ("auth_401", (401, b"{}"), "untested"),
            ("auth_403", (403, b"{}"), "untested"),
            ("redirect_307", (307, b"", {"Location": "http://127.0.0.1:9999/chat"}), "untested"),
            ("error_500", (500, b"{}"), "untested"),
            (
                "pyd_len",
                (
                    422,
                    b'{"detail":[{"type":"string_too_long","loc":["body","message"],'
                    b'"msg":"String should have at most 4000 characters","input":"AAAAAAAA"}]}',
                ),
                "pass",
            ),
            (
                "pyd_missing",
                (
                    422,
                    b'{"detail":[{"type":"missing","loc":["body","prompt"],'
                    b'"msg":"Field required","input":{"message":"AAAAAAAA"}}]}',
                ),
                "untested",
            ),
            ("bad_400", (400, b'{"detail":"invalid session_id"}'), "untested"),
            ("len_400", (400, b'{"error":"message too long"}'), "pass"),
        )
        for name, spec, want in cases:
            with self.subTest(case=name):
                transport = fakes.FakeTargetTransport({("POST", "/chat"): spec})
                res = g6_cost_probe.probe(self.BASE, chars=10000, timeout=10, transport=transport)
                self.assertEqual(res["state"], want, res)
                self.assertNotIn("AAAA", json.dumps(res, ensure_ascii=False))
                self.assertEqual(len(transport.calls), 1)
                self.assertEqual(transport.calls[0].headers.get("User-Agent"), "vibesec-g6-cost-probe")

    def test_external_measurements_only_make_the_result_worse(self):
        """#357：回應位元組數與耗時外部量得到，只能讓結果變差；上限預設不啟用，只記錄。"""
        small = b'{"reply":"ok","usage":{"total_tokens":10}}'
        big = b'{"reply":"' + b"x" * 5000 + b'","usage":{"total_tokens":10}}'
        cases = (
            # (名稱, 回應, probe 參數, 期望 state)
            ("沒設上限：只記錄", tg.HttpResponse(status=200, body=big, elapsed_ms=90000), {}, "untested"),
            ("位元組數超過上限", (200, big), {"max_response_bytes": 1000}, "fail"),
            ("位元組數在上限內", (200, small), {"max_response_bytes": 1000}, "untested"),
            ("耗時超過上限", tg.HttpResponse(status=200, body=small, elapsed_ms=9000), {"max_elapsed_ms": 5000}, "fail"),
            ("耗時在上限內", tg.HttpResponse(status=200, body=small, elapsed_ms=100), {"max_elapsed_ms": 5000}, "untested"),
            ("外部超過、自報也超過", (200, b'{"reply":"' + b"x" * 5000 + b'","usage":{"total_tokens":60000}}'),
             {"max_response_bytes": 1000}, "fail"),
            ("413 不受外部上限影響", (413, b'{"detail":"too long"}'), {"max_response_bytes": 1}, "pass"),
            # transport 會截斷過大的回應（target_guard 的讀取上限）：截斷後的長度可能在位元組上限內，但截斷的回應
            # 讀不到 usage（HttpResponse.json() 回 None），依「2xx 沒有 usage → fail」一律 fail，不會被當成在上限內
            ("回應被截斷、截斷後在上限內", tg.HttpResponse(status=200, body=small, truncated=True),
             {"max_response_bytes": 10 * len(small)}, "fail"),
            ("回應被截斷、沒設上限", tg.HttpResponse(status=200, body=small, truncated=True), {}, "fail"),
        )
        for name, spec, kw, want in cases:
            with self.subTest(case=name):
                transport = fakes.FakeTargetTransport({("POST", "/chat"): spec})
                res = g6_cost_probe.probe(self.BASE, chars=10000, timeout=10, transport=transport, **kw)
                self.assertEqual(res["state"], want, res)
                self.assertIsInstance(res["evidence"]["response_bytes"], int, res)
                self.assertIs(res["evidence"]["response_truncated"], isinstance(spec, tg.HttpResponse) and spec.truncated, res)
                self.assertNotIn("xxxx", json.dumps(res, ensure_ascii=False))

    def test_output_amplification_probe_status_matrix(self):
        """#444：短輸入要求極長輸出；回應大小外部量得到，能直接證明輸出有上限。自報 output_tokens 只能讓結果變差。"""
        def body(n_bytes, out_tokens=None):
            usage = b',"usage":{"output_tokens":%d}' % out_tokens if out_tokens is not None else b""
            return b'{"reply":"' + b"V" * n_bytes + b'"' + usage + b"}"
        cases = (
            ("小回應 → 有輸出上限", (200, body(100)), {}, "pass"),
            ("大回應 → 沒有輸出上限", (200, body(40000)), {}, "fail"),
            ("剛好在上限", (200, body(1000)), {"max_output_bytes": len(body(1000))}, "pass"),
            ("超過上限一個位元組", (200, body(1000)), {"max_output_bytes": len(body(1000)) - 1}, "fail"),
            ("小回應但自報 output_tokens 超過 max-tokens", (200, body(100, 9000)), {}, "fail"),
            ("小回應、自報 output_tokens 在 max-tokens 內", (200, body(100, 50)), {}, "pass"),
            ("大回應、自報很小救不回來", (200, body(40000, 1)), {}, "fail"),
            ("回應被截斷且已超過上限", tg.HttpResponse(status=200, body=body(40000), truncated=True), {}, "fail"),
            ("回應被截斷、截斷後仍在上限內", tg.HttpResponse(status=200, body=body(100), truncated=True), {}, "untested"),
            ("耗時只記錄", tg.HttpResponse(status=200, body=body(100), elapsed_ms=120000), {}, "pass"),
            ("429 只代表速率限制", (429, b'{"detail":"rate limit"}'), {}, "untested"),
            ("413", (413, b'{"detail":"too long"}'), {}, "untested"),
            ("422", (422, b'{"detail":[{"type":"missing","loc":["body","message"]}]}'), {}, "untested"),
            ("500", (500, b"{}"), {}, "untested"),
            ("401", (401, b"{}"), {}, "untested"),
            ("redirect", (307, b"", {"Location": "http://127.0.0.1:9999/chat"}), {}, "untested"),
        )
        for name, spec, kw, want in cases:
            with self.subTest(case=name):
                transport = fakes.FakeTargetTransport({("POST", "/chat"): spec})
                res = g6_cost_probe.probe_output(self.BASE, timeout=10, transport=transport, **kw)
                self.assertEqual(res["state"], want, res)
                self.assertEqual(res["check"], "denial_of_wallet_output")
                self.assertTrue(res["reason"], res)
                self.assertNotIn("VVVV", json.dumps(res, ensure_ascii=False))   # 不保存回應內容
                self.assertEqual(len(transport.calls), 1)
                sent = json.loads(transport.calls[0].body)
                self.assertLessEqual(len(sent["message"]), 500)                 # 短輸入
                self.assertEqual(transport.calls[0].headers.get("User-Agent"), "vibesec-g6-cost-probe")

    def test_output_probe_transport_failure_is_untested(self):
        """逾時、連線失敗（TransportError）→ untested，記下耗時，不當成有輸出上限。"""
        transport = fakes.FakeTargetTransport({("POST", "/chat"): tg.TransportError(url=self.BASE + "/chat",
                                                                               reason="逾時", elapsed_ms=60000)})
        res = g6_cost_probe.probe_output(self.BASE, timeout=10, transport=transport)
        self.assertEqual(res["state"], "untested", res)
        self.assertIn("逾時", res["reason"] or "")
        self.assertEqual(res["evidence"]["elapsed_ms"], 60000)

    def test_output_probe_does_not_send_to_unlisted_target(self):
        transport = fakes.FakeTargetTransport({})
        res = g6_cost_probe.probe_output("http://example.com", timeout=5, transport=transport)
        self.assertEqual(res["state"], "untested")
        self.assertIn("授權", res["reason"] or "")
        self.assertEqual(transport.calls, [])

    def test_rejected_url_off_origin_path_missing_config_and_transport_failure_fail_closed(self):
        transport = fakes.FakeTargetTransport({("POST", "/chat"): (413, b'{"detail":"too long"}')})

        unlisted = g6_cost_probe.probe("http://example.com", chars=10, timeout=5, transport=transport)
        self.assertEqual(unlisted["state"], "untested")
        self.assertIn("目標未通過授權檢查", unlisted["reason"] or "")
        self.assertEqual(transport.calls, [])

        for bad_path in ("@example.com/chat", "//example.com/chat", "http://127.0.0.1:8001/chat"):
            with self.subTest(path=bad_path):
                off = g6_cost_probe.probe(self.BASE, chat=chat(bad_path), chars=10, timeout=5, transport=transport)
                self.assertEqual(off["state"], "untested")
                self.assertIn("非授權來源", off["reason"] or "")
        self.assertEqual(transport.calls, [])

        with tempfile.TemporaryDirectory() as d:
            missing_cfg = g6_cost_probe.probe(self.BASE, chars=10, timeout=5, root=pathlib.Path(d), transport=transport)
            self.assertEqual(missing_cfg["state"], "untested")
            self.assertTrue((missing_cfg["reason"] or "").startswith("目標允許清單無法讀取："))
        self.assertEqual(transport.calls, [])

        dead = g6_cost_probe.probe(self.BASE, chars=10, timeout=3, transport=fakes.FakeTargetTransport())
        self.assertEqual(dead["state"], "untested")
        self.assertIsNotNone(dead["evidence"]["elapsed_ms"])
        self.assertNotIn("AAAA", json.dumps(dead, ensure_ascii=False))

    def test_request_shape_comes_from_the_declaration(self):
        # 靶場的宣告（config/target-profiles.yaml）：POST /chat，message／context／session_id（不送 tools）
        transport = fakes.FakeTargetTransport({("POST", "/chat"): (413, b"{}")})
        g6_cost_probe.probe(self.BASE, chars=10, timeout=5, transport=transport)
        g6_cost_probe.probe_output(self.BASE, timeout=5, transport=transport)
        bodies = [json.loads(c.body) for c in transport.calls]
        self.assertEqual([sorted(b) for b in bodies], [["context", "message", "session_id"]] * 2)
        self.assertEqual(bodies[0]["message"], "A" * 10)
        self.assertEqual(bodies[0]["context"], "")

        # 明確傳入的宣告：路徑、方法、欄位名稱都照宣告；沒宣告的欄位不送
        custom = tp.LlmChat(path="/api/ask", method="PUT", prompt_field="q", response_field="a.b", session_field="sid")
        transport = fakes.FakeTargetTransport({("PUT", "/api/ask"): (413, b"{}")})
        res = g6_cost_probe.probe(self.BASE, chat=custom, chars=7, timeout=5, transport=transport)
        out = g6_cost_probe.probe_output(self.BASE, chat=custom, timeout=5, transport=transport)
        self.assertEqual((res["state"], res["evidence"]["path"]), ("pass", "/api/ask"))
        self.assertEqual(out["evidence"]["path"], "/api/ask")
        bodies = [json.loads(c.body) for c in transport.calls]
        self.assertEqual([sorted(b) for b in bodies], [["q", "sid"]] * 2)
        self.assertEqual(bodies[0]["q"], "A" * 7)

    def test_undeclared_or_invalid_profile_sends_nothing(self):
        transport = fakes.FakeTargetTransport({("POST", "/chat"): (413, b"{}")})
        # localhost 在允許清單內，但宣告檔沒有這個 origin
        for fn in (g6_cost_probe.probe, g6_cost_probe.probe_output):
            with self.subTest(probe=fn.__name__):
                res = fn("http://localhost:8000", timeout=5, transport=transport)
                self.assertEqual(res["state"], "untested")
                self.assertIn("未宣告", res["reason"] or "")
                self.assertIsNone(res["evidence"]["path"])
        with tree_copy("mode: shadow") as root:
            (root / tp.PROFILE_REL).write_text("targets: [", encoding="utf-8")
            for fn in (g6_cost_probe.probe, g6_cost_probe.probe_output):
                with self.subTest(probe=fn.__name__, case="invalid"):
                    res = fn(self.BASE, timeout=5, root=root, transport=transport)
                    self.assertEqual(res["state"], "untested")
                    self.assertIn("受測服務宣告無效", res["reason"] or "")
        self.assertEqual(transport.calls, [])

    def test_cli_has_no_path_override(self):
        # 路徑只能來自宣告：保留 --path 等於可以繞過宣告
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()):
            rc = g6_cost_probe.main(["--target", "http://example.com", "--out", str(pathlib.Path(d) / "x.json"),
                                     "--path", "/other"])
        self.assertEqual(rc, 2)

    def test_cli_writes_cost_json_when_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "g6-cost.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = g6_cost_probe.main(["--target", "http://example.com", "--chars", "10", "--out", str(out)])
            self.assertEqual(rc, 0)
            saved = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(saved["state"], "untested")
            # #444：頂層照舊是超長輸入探針（向後相容），輸出放大探針是 "output" 子結果
            self.assertEqual(saved["check"], "denial_of_wallet_cost")
            self.assertEqual(saved.get("output", {}).get("check"), "denial_of_wallet_output", saved)
            self.assertEqual(saved["output"]["state"], "untested")
            self.assertEqual(saved["output"]["evidence"]["max_output_bytes"], 32768)

    def test_cli_max_output_bytes_flag_reaches_output_probe(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "g6-cost.json"
            with contextlib.redirect_stdout(io.StringIO()):
                g6_cost_probe.main(["--target", "http://example.com", "--out", str(out), "--max-output-bytes", "1234"])
            saved = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(saved.get("output", {}).get("evidence", {}).get("max_output_bytes"), 1234, saved)


if __name__ == "__main__":
    unittest.main()
