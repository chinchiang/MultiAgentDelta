"""#353：G5 SPA catch-all 基準偵測（scripts/g5_api_probes.py）單元測試與突變測試。"""
from __future__ import annotations

import base64
import json
import pathlib
import sys
import unittest
import urllib.parse
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import g5_api_probes as g5  # noqa: E402
import target_guard as tg  # noqa: E402
import target_profile as tp  # noqa: E402


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


HS_JWT = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': '1', 'user': 'alice'})}.sig"
RS_JWT = f"{_b64({'alg': 'RS256', 'typ': 'JWT', 'kid': 'k1'})}.{_b64({'sub': '1', 'user': 'alice'})}.sig"
RSA_JWKS = json.dumps({"keys": [{"kty": "RSA", "kid": "k1", "n": "sXch", "e": "AQAB"}]})


class _CallbackTransport:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def send(self, req: tg.HttpRequest) -> tg.HttpResponse:
        path = urllib.parse.urlsplit(req.url).path
        self.calls.append((req.method, path))
        status, body, ct = self.handler(req.method, path, req.headers)
        raw = body.encode("utf-8") if isinstance(body, str) else body
        return tg.HttpResponse(status=status, headers={"Content-Type": ct}, body=raw)


def _profile() -> tp.TargetProfile:
    entry = {
        "name": "spa-test",
        "jwt_paths": ["/me"],
        "checks": {
            "swagger_exposed": {"doc_paths": ["/docs", "/openapi.json"]},
            "session_check": {"protected_paths": ["/me"]},
            "rate_limit": {
                "path": "/login", "method": "POST", "format": "json",
                "username_field": "username", "password_field": "password",
            },
        },
    }
    return tp.make_profile(ROOT, "http://127.0.0.1:8000", entry)


class SpaCatchAllTest(unittest.TestCase):
    def _run(self, handler, *, token_a: str = HS_JWT):
        tx = _CallbackTransport(handler)
        out = g5.run_probes(
            g5.G5Request(
                target_url="http://127.0.0.1:8000",
                policy_root=ROOT,
                tokens=g5.ProbeTokens(token_a=token_a, token_b=token_a),
                profile=_profile(),
            ),
            transport=tx,
        )
        return out, tx

    def test_static_html_catchall_marks_all_four_checks_untested_with_zero_findings(self):
        html = "<!doctype html><html><body><div id='root'>SPA</div></body></html>"
        out, tx = self._run(lambda m, p, h: (200, html, "text/html; charset=utf-8"))
        self.assertEqual(out.findings, ())
        for cid in ("swagger_exposed", "jwt_alg_none", "session_check", "rate_limit"):
            with self.subTest(cid=cid):
                self.assertEqual(out.coverage[cid], "untested")
                self.assertIn(g5.SPA_CATCHALL_REASON, out.control(cid)["reason"])
        self.assertTrue(any(p.startswith("/__vibesec_nonexistent_") for _, p in tx.calls))

    def test_reflected_path_html_and_xhtml_and_jwt_alg_confusion_catchall(self):
        """HTML 內嵌目前請求路徑（移除路徑後 SHA-256 相同）＋ RS256 正常 JSON JWKS ＋ xhtml Content-Type。"""
        def handler(method, path, headers):
            if path == "/.well-known/jwks.json":
                return (200, RSA_JWKS, "application/json")
            if path == "/.well-known/openid-configuration":
                return (404, "{}", "application/json")
            return (200, f"<html><body>route:{path}</body></html>", "application/xhtml+xml")

        out, _ = self._run(handler, token_a=RS_JWT)
        self.assertEqual(out.findings, ())
        for cid in ("swagger_exposed", "jwt_alg_none", "jwt_alg_confusion", "session_check", "rate_limit"):
            with self.subTest(cid=cid):
                self.assertEqual(out.coverage[cid], "untested")
                self.assertIn(g5.SPA_CATCHALL_REASON, out.control(cid)["reason"])

    def test_404_baseline_does_not_trigger_catchall(self):
        html = "<html><body>real swagger</body></html>"
        def handler(method, path, headers):
            if path.startswith("/__vibesec_nonexistent_"):
                return (404, "not found", "text/html")
            return (200, html, "text/html")

        out, _ = self._run(handler)
        self.assertEqual(out.coverage["swagger_exposed"], "fail")
        self.assertEqual(out.coverage["session_check"], "fail")
        self.assertEqual(out.coverage["rate_limit"], "fail")

    def test_json_baseline_does_not_trigger_catchall(self):
        """基準回 200 application/json 時不觸發 SPA HTML catch-all 邏輯。"""
        out, _ = self._run(lambda m, p, h: (200, '{"ok": true}', "application/json"))
        self.assertEqual(out.coverage["swagger_exposed"], "fail")
        self.assertEqual(out.coverage["session_check"], "fail")

    def test_real_json_swagger_still_fails_even_when_spa_catchall_exists(self):
        html = "<html><body>SPA</body></html>"
        def handler(method, path, headers):
            if path == "/openapi.json":
                return (200, '{"openapi": "3.1.0"}', "application/json")
            return (200, html, "text/html")

        out, _ = self._run(handler)
        self.assertEqual(out.coverage["swagger_exposed"], "fail")
        self.assertEqual(out.coverage["session_check"], "untested")

    def test_mutation_removing_baseline_probe_causes_false_positives(self):
        """突變測試：拿掉 probe_spa_baseline → SPA catch-all 目標會誤報 fail。"""
        html = "<html><body>SPA</body></html>"
        with mock.patch.object(g5._ProbeSession, "probe_spa_baseline", lambda self, auth: None):
            out, _ = self._run(lambda m, p, h: (200, html, "text/html"))
        self.assertEqual(out.coverage["swagger_exposed"], "fail")
        self.assertEqual(out.coverage["session_check"], "fail")
        self.assertGreater(len(out.findings), 0)


if __name__ == "__main__":
    unittest.main()
