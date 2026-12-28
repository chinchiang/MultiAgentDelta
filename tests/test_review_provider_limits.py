"""review_provider.py 回應大小上限測試。 / Response size limit tests for scripts/review_provider.py."""
from __future__ import annotations

import http.server
import json
import pathlib
import sys
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import review_provider as rp  # noqa: E402


class _OversizeHandler(http.server.BaseHTTPRequestHandler):
    payload: bytes = b"{}"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass


class ReviewProviderSizeLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OversizeHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_post_rejects_response_exceeding_max_bytes(self) -> None:
        _OversizeHandler.payload = json.dumps({"pad": "x" * 2048}).encode("utf-8")
        with self.assertRaises(RuntimeError) as ctx:
            rp._post(
                f"http://127.0.0.1:{self.port}/v1/chat/completions",
                {},
                {"model": "test"},
                timeout=5,
                direct=True,
                max_bytes=256,
            )
        self.assertIn("超過大小上限", str(ctx.exception))

    def test_post_accepts_response_within_max_bytes(self) -> None:
        _OversizeHandler.payload = json.dumps({"ok": True}).encode("utf-8")
        res = rp._post(
            f"http://127.0.0.1:{self.port}/v1/chat/completions",
            {},
            {"model": "test"},
            timeout=5,
            direct=True,
            max_bytes=256,
        )
        self.assertEqual(res, {"ok": True})


if __name__ == "__main__":
    unittest.main()
