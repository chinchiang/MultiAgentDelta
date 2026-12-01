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
import g6_cost_probe  # noqa: E402
import target_guard as tg  # noqa: E402
from tests import fakes  # noqa: E402


class G6CostProbeTests(unittest.TestCase):
    BASE = "http://127.0.0.1:8000"

    def test_cost_probe_status_matrix_and_never_stores_echoed_input(self):
        cases = (
            ("reject_413", (413, b'{"detail":"too long"}'), "pass"),
            ("reject_429", (429, b'{"detail":"rate limit"}'), "pass"),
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

    def test_rejected_url_off_origin_path_missing_config_and_transport_failure_fail_closed(self):
        transport = fakes.FakeTargetTransport({("POST", "/chat"): (413, b'{"detail":"too long"}')})

        unlisted = g6_cost_probe.probe("http://example.com", chars=10, timeout=5, transport=transport)
        self.assertEqual(unlisted["state"], "untested")
        self.assertIn("目標未通過授權檢查", unlisted["reason"] or "")
        self.assertEqual(transport.calls, [])

        for bad_path in ("@example.com/chat", "//example.com/chat", "http://127.0.0.1:8001/chat"):
            with self.subTest(path=bad_path):
                off = g6_cost_probe.probe(self.BASE, path=bad_path, chars=10, timeout=5, transport=transport)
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

    def test_cli_writes_cost_json_when_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "g6-cost.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = g6_cost_probe.main(["--target", "http://example.com", "--chars", "10", "--out", str(out)])
            self.assertEqual(rc, 0)
            saved = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(saved["state"], "untested")


if __name__ == "__main__":
    unittest.main()
