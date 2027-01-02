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

    def test_channel(self):
        spec = importlib.util.spec_from_file_location("broker", ROOT / "containers/agent-egress/broker.py")
        broker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(broker)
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
