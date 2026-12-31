"""G5 雙帳號動態登入與靜態 JWT exp 過期檢查測試（#545）。"""
import base64
import datetime
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g5_api_probes  # noqa: E402
import g5_auth  # noqa: E402
import target_guard  # noqa: E402
import target_profile  # noqa: E402


def make_jwt(payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.sig"


class TestG5Auth(unittest.TestCase):
    def setUp(self):
        self.now = 1_750_000_000.0
        self.valid_a = make_jwt({"sub": "alice", "exp": int(self.now + 3600)})
        self.valid_b = make_jwt({"sub": "bob", "exp": int(self.now + 3600)})
        self.expired_a = make_jwt({"sub": "alice", "exp": int(self.now - 10)})
        self.soon_expired_a = make_jwt({"sub": "alice", "exp": int(self.now + 30)})

    def test_password_login_success_acquires_both_tokens(self):
        prof = target_profile.TargetProfile(
            origin="http://127.0.0.1:8000",
            name="vulnapp",
            entry={
                "name": "vulnapp",
                "auth": {
                    "kind": "password_login",
                    "path": "/login",
                    "method": "POST",
                    "format": "json",
                    "username_field": "username",
                    "password_field": "password",
                    "token_path": "data.access_token",
                },
                "checks": {},
            },
        )
        seen = []

        class FakeTransport:
            def send(self_t, req):
                payload = json.loads(req.body.decode("utf-8"))
                seen.append((req.url, req.method, payload["username"]))
                tok = self.valid_a if payload["username"] == "alice" else self.valid_b
                return target_guard.HttpResponse(status=200, headers={}, body=json.dumps({"data": {"access_token": tok}}))

        res = g5_auth.acquire_tokens(
            "http://127.0.0.1:8000",
            prof,
            {"VIBESEC_USER_A": "alice", "VIBESEC_PASS_A": "pa", "VIBESEC_USER_B": "bob", "VIBESEC_PASS_B": "pb"},
            root=ROOT,
            transport=FakeTransport(),
            now=self.now,
        )
        self.assertIsNone(res.error_reason)
        self.assertEqual(res.source, "dynamic")
        self.assertEqual(res.token_a, self.valid_a)
        self.assertEqual(res.token_b, self.valid_b)
        self.assertEqual([u for _, _, u in seen], ["alice", "bob"])

    def test_oauth_client_credentials_success(self):
        prof = target_profile.TargetProfile(
            origin="http://127.0.0.1:8000",
            name="stg",
            entry={
                "name": "stg",
                "auth": {
                    "kind": "oauth_client_credentials",
                    "token_url": "https://auth.example/oauth/token",
                    "scope": "read:orders",
                    "token_path": "access_token",
                },
                "checks": {},
            },
        )

        def fake_oauth_transport(url, method, fmt, fields):
            self.assertEqual(url, "https://auth.example/oauth/token")
            self.assertEqual(fmt, "form")
            self.assertEqual(fields["grant_type"], "client_credentials")
            self.assertEqual(fields["scope"], "read:orders")
            tok = self.valid_a if fields["client_id"] == "cid-a" else self.valid_b
            return 200, json.dumps({"access_token": tok})

        res = g5_auth.acquire_tokens(
            "http://127.0.0.1:8000",
            prof,
            {
                "VIBESEC_CLIENT_ID_A": "cid-a",
                "VIBESEC_CLIENT_SECRET_A": "sec-a",
                "VIBESEC_CLIENT_ID_B": "cid-b",
                "VIBESEC_CLIENT_SECRET_B": "sec-b",
            },
            root=ROOT,
            transport=fake_oauth_transport,
            now=self.now,
        )
        self.assertIsNone(res.error_reason)
        self.assertEqual(res.token_a, self.valid_a)
        self.assertEqual(res.token_b, self.valid_b)

    def test_dynamic_login_failure_is_incomplete_and_does_not_fallback(self):
        prof = target_profile.TargetProfile(
            origin="http://127.0.0.1:8000",
            name="vulnapp",
            entry={
                "name": "vulnapp",
                "auth": {
                    "kind": "password_login",
                    "path": "/login",
                    "method": "POST",
                    "format": "json",
                    "username_field": "username",
                    "password_field": "password",
                    "token_path": "access_token",
                },
                "checks": {},
            },
        )

        class FailTransport:
            def send(self_t, req):
                return target_guard.HttpResponse(status=401, headers={}, body='{"detail":"invalid"}')

        res = g5_auth.acquire_tokens(
            "http://127.0.0.1:8000",
            prof,
            {
                "VIBESEC_USER_A": "alice",
                "VIBESEC_PASS_A": "wrong",
                "VIBESEC_TOKEN_A": self.valid_a,   # 即使提供靜態 token，動態登入失敗也不得靜默退回
            },
            root=ROOT,
            transport=FailTransport(),
            now=self.now,
        )
        self.assertIsNotNone(res.error_reason)
        self.assertIn("動態登入失敗", res.error_reason)
        self.assertIsNone(res.token_a)

        # 餵入 g5_api_probes：應直接 incomplete，0 個探針請求
        calls = []

        def probe_transport(*args, **kwargs):
            calls.append(args)
            return target_guard.HttpResponse(status=200, headers={}, body="ok")

        out = g5_api_probes.run_probes(
            g5_api_probes.G5Request(
                target_url="http://127.0.0.1:8000",
                policy_root=ROOT,
                tokens=g5_api_probes.ProbeTokens(auth_error=res.error_reason),
                profile=prof,
                started_at=datetime.datetime.fromtimestamp(self.now, tz=datetime.timezone.utc),
            ),
            transport=probe_transport,
        )
        self.assertEqual(out.gate["status"], "incomplete")
        self.assertIn("動態登入失敗", out.gate["status_reason"])
        self.assertEqual(calls, [])

    def test_static_expired_jwt_is_incomplete_without_sending_probes(self):
        prof = target_profile.TargetProfile(origin="http://127.0.0.1:8000", name="vulnapp", entry={"name": "vulnapp", "checks": {}})
        for label, tok in (("已過期", self.expired_a), ("60 秒內過期", self.soon_expired_a)):
            with self.subTest(label=label):
                calls = []

                def probe_transport(*args, **kwargs):
                    calls.append(args)
                    return target_guard.HttpResponse(status=200, headers={}, body="ok")

                out = g5_api_probes.run_probes(
                    g5_api_probes.G5Request(
                        target_url="http://127.0.0.1:8000",
                        policy_root=ROOT,
                        tokens=g5_api_probes.ProbeTokens(token_a=tok, token_b=self.valid_b),
                        profile=prof,
                        started_at=datetime.datetime.fromtimestamp(self.now, tz=datetime.timezone.utc),
                    ),
                    transport=probe_transport,
                )
                self.assertEqual(out.gate["status"], "incomplete")
                self.assertIn("token_expired", out.gate["status_reason"])
                self.assertEqual(calls, [])

    def test_static_opaque_token_allowed_with_note(self):
        prof = target_profile.NoProfile(origin="http://127.0.0.1:8000")
        res = g5_auth.acquire_tokens(
            "http://127.0.0.1:8000",
            prof,
            {"VIBESEC_TOKEN_A": "opaque-token-a", "VIBESEC_TOKEN_B": "opaque-token-b"},
            root=ROOT,
            now=self.now,
        )
        self.assertIsNone(res.error_reason)
        self.assertEqual(res.token_a, "opaque-token-a")
        self.assertIn(g5_auth.OPAQUE_TOKEN_NOTE, res.notes)


if __name__ == "__main__":
    unittest.main()
