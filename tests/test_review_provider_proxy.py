"""能收敏感分級的 provider 與純 HTTP 端點不經環境變數指定的 proxy（#570，AGENTS.md 規則 7）。

review_provider 以前對所有 provider 都套用 http_proxy／https_proxy。地端 provider（lmstudio-local、onprem_vllm）是純 HTTP、
允許 confidential／pii；環境設了 proxy 時（企業網路、agent 沙箱），審查包與 bearer token 會以明文送到 proxy。
這裡啟動一個假 proxy 與一個假的地端端點，設好 http_proxy 後呼叫，檢查請求到了哪一邊。
"""
import http.server
import importlib
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import review_provider  # noqa: E402
import vibesec_providers  # noqa: E402
from vibesec_provenance import PEPPER_ENV, seal  # noqa: E402

OPINION = {"verdict": "confirm", "rationale": "r", "cited_evidence": ["a:1"]}
# 同一份回應同時帶 Chat Completions 與 Anthropic Messages 兩種形狀，兩種 kind 的 provider 都讀得到
REPLY = json.dumps({"model": "m-served", "choices": [{"message": {"content": json.dumps(OPINION)}}],
                    "content": [{"type": "text", "text": json.dumps(OPINION)}]}).encode()
PEPPER = "p" * 40
TOKEN = "local-token-xyz"


def serve(seen: list):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append({"path": self.path, "auth": self.headers.get("Authorization")})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(REPLY)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class ProviderProxy(unittest.TestCase):
    def setUp(self):
        self.at_provider, self.at_proxy = [], []
        self.provider, self.proxy = serve(self.at_provider), serve(self.at_proxy)
        self.addCleanup(self.provider.server_close)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.provider.shutdown)
        self.addCleanup(self.proxy.shutdown)
        self.base = f"http://127.0.0.1:{self.provider.server_address[1]}"
        proxy_url = f"http://127.0.0.1:{self.proxy.server_address[1]}"
        # ProxyHandler 在建立時讀環境變數：設好之後重新載入模組，離開時再載入一次還原
        patch = mock.patch.dict(os.environ, {"http_proxy": proxy_url, "HTTP_PROXY": proxy_url, "no_proxy": "", "NO_PROXY": ""})
        patch.start()
        importlib.reload(review_provider)
        self.addCleanup(importlib.reload, review_provider)
        self.addCleanup(patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / "config/harness/roles").mkdir(parents=True)
        (self.root / "config/harness/roles/architecture.md").write_text(
            "---\nprompt_version: architecture@2026-01-01.1\n---\n角色\n", encoding="utf-8")
        every = ["public", "internal", "confidential", "pii"]
        mk = lambda **kw: {"family": "openai", "kind": "openai_compatible", "base_url": self.base, "api_key_env": "K",
                           "model": "m", "timeout_seconds": 5, "allowed_data_classes": every, "enabled": True, **kw}
        (self.root / "config/providers.yaml").write_text(yaml.safe_dump({
            "providers": {"onprem": mk(), "onprem-anthropic": mk(kind="anthropic"), "plain": mk(allowed_data_classes=["public", "internal"])},
            "rotation": {"sensitive_data_providers": ["onprem", "onprem-anthropic"],
                         "budget": {"max_calls_per_run": 400, "max_calls_per_finding": 24}}}), encoding="utf-8")
        import subprocess, vibesec_signing
        skey = self.root / "test-signing-key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(skey), "-q"], check=True, timeout=30)
        skey.chmod(0o600)
        self.env = {"K": TOKEN, PEPPER_ENV: PEPPER, "HOME": str(self.root), vibesec_signing.SIGNING_KEY_ENV: str(skey)}
        self.packet = seal({"finding": {"id": "VS-20260101-00000000"}, "round": 1}, "review-packet", PEPPER.encode())

    def test_the_fake_proxy_receives_requests_that_do_use_the_environment_proxy(self):
        """對照組：這組假 proxy 真的會收到走環境 proxy 的請求，下面兩個測試的「沒收到」才有意義。"""
        review_provider._post(self.base + "/chat/completions", {}, {"model": "m"}, 5)
        self.assertEqual(len(self.at_proxy), 1, "走環境 proxy 的請求沒有到假 proxy：測試環境不成立")

    def test_a_pii_packet_to_a_sensitive_provider_does_not_pass_through_the_proxy(self):
        r = review_provider.call("onprem", "architecture", "pii", self.packet, self.root, self.env)
        self.assertEqual(r["state"], "ran", r)
        self.assertEqual(self.at_proxy, [], "pii 審查包與 bearer token 經過了環境變數指定的 proxy")
        self.assertEqual([s["auth"] for s in self.at_provider], [f"Bearer {TOKEN}"])

    def test_an_anthropic_kind_sensitive_provider_does_not_pass_through_the_proxy(self):
        r = review_provider.call("onprem-anthropic", "architecture", "confidential", self.packet, self.root, self.env)
        self.assertEqual(r["state"], "ran", r)
        self.assertEqual(self.at_proxy, [], "confidential 審查包經過了環境變數指定的 proxy")
        self.assertEqual(len(self.at_provider), 1)

    def test_a_plain_http_endpoint_does_not_pass_through_the_proxy_even_when_not_sensitive(self):
        packet = seal({"fixture": "synthetic"}, "eval-fixture", PEPPER.encode())
        r = review_provider.call("plain", "architecture", "internal", packet, self.root, self.env)
        self.assertEqual(r["state"], "ran", r)
        self.assertEqual(self.at_proxy, [], "純 HTTP 的請求以明文經過了 proxy")
        self.assertEqual(len(self.at_provider), 1)


class ConnectsDirectly(unittest.TestCase):
    CONFIG = {"providers": {
        "cloud": {"base_url": "https://api.example.com/v1"},
        "onprem-tls": {"base_url": "https://llm.internal/v1"},
        "local": {"base_url": "HTTP://127.0.0.1:5422/v1"},
        "bedrock": {"kind": "bedrock"}},
        "rotation": {"sensitive_data_providers": ["onprem-tls"]}}

    def test_only_sensitive_providers_and_plain_http_endpoints_connect_directly(self):
        got = {n: vibesec_providers.connects_directly(self.CONFIG, n) for n in self.CONFIG["providers"]}
        self.assertEqual(got, {"cloud": False, "onprem-tls": True, "local": True, "bedrock": False})

    def test_an_unknown_provider_connects_directly(self):
        """查不到設定時不走 proxy（fail closed）：呼叫端另有 may_send 拒絕不存在的 provider。"""
        self.assertTrue(vibesec_providers.connects_directly(self.CONFIG, "nope"))


if __name__ == "__main__":
    unittest.main()
