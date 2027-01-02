"""專案審查及唯讀出口的合成測試。"""
import importlib.util
from pathlib import Path
import socket
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review


class ProjectBoundaries(unittest.TestCase):
    def test_independent_evidence(self):
        scope = {"a": "f" * 40}
        payload = dict(round=1, peer_opinions_included=False, review_scope={"files": scope})
        valid = g4_review.independent_call
        self.assertTrue(valid(payload, scope))
        for change in [dict(round=2), dict(round=True), dict(peer_opinions_included=True),
                       dict(review_scope={"files": {}}), dict(review_scope={"files": {"b": "a" * 40}})]:
            self.assertFalse(valid({**payload, **change}, scope))
        self.assertFalse(valid(payload, {**scope, "b": "0" * 40}))

    def broker(self):
        spec = importlib.util.spec_from_file_location("broker", ROOT / "containers/agent-egress/broker.py")
        broker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(broker)
        return broker

    def test_channel(self):
        broker = self.broker()
        for request in (b"main", b"main\x00", b"https://example.invalid", b"main" * 300):
            client, server = socket.socketpair(type=socket.SOCK_SEQPACKET)
            with client, server:
                client.send(request)
                broker.reply(server, b"a" * 40)
                self.assertEqual(client.recv(128), b"a" * 40 if request == b"main" else b"denied")

    def test_sensitive_override_is_closed(self):
        import vibesec_providers as providers
        cfg = {"providers": {"local": {}}, "rotation": {"sensitive_data_providers": ["local"]}}
        for key in ["transport", "proxy", "kind", "base_url", "endpoint", "headers"]:
            self.assertTrue(providers.override_problems({"providers": {"local": {key: "other"}}}, cfg), key)

    def test_fixed_https(self):
        import ssl
        import urllib.request
        from unittest.mock import patch, MagicMock
        broker = self.broker()
        self.assertTrue(hasattr(broker, "opener"))
        client = broker.opener()
        self.assertEqual([type(h) for h in client.handlers], [urllib.request.HTTPSHandler])
        tls = client.handlers[0]._context
        self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(tls.check_hostname)
        with patch.object(urllib.request.HTTPSHandler, "https_open") as request:
            response = MagicMock()
            request.return_value.__enter__.return_value = response
            for response.status, value in [(302, b"1" * 40), (200, b"1" * 41), (200, b"x" * 40)]:
                response.read.return_value = value
                with self.assertRaises(ValueError):
                    broker.revision()
            self.assertEqual(request.call_count, 3)
            for call in request.call_args_list:
                self.assertEqual(call.args[0].full_url, "https://api.github.com/repos/chinchiang/MultiAgentDelta/commits/main")

    def test_health_in_image(self):
        image = (ROOT / "containers/agent-egress/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("HEALTHCHECK ", image)
        self.assertIn('"health"', image)
