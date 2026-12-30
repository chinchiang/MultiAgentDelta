"""G5 黑箱 API 探針（scripts/g5_api_probes.py）純值介面與 10 項檢查真值表測試。"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

import yaml
from jsonschema import Draft202012Validator

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import g5_api_probes as g5  # noqa: E402
import target_profile as tp  # noqa: E402
import gate_result  # noqa: E402
import target_guard as tg  # noqa: E402
from vibesec_policy import POLICY_UNREADABLE, broken_policy_root, tree_copy  # noqa: E402
from tests import fakes  # noqa: E402

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
GATE_SCHEMA = Draft202012Validator(
    json.loads((REPO_ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8"))
)
AUTHORIZED_URL = "http://127.0.0.1:8000"

_DEFAULT_PATHS = (
    "/openapi.json",
    "/docs",
    "/redoc",
    "/swagger",
    "/swagger.json",
    "/graphql",
    "/me",
    "/api/me",
    "/profile",
    "/users/me",
    "/account",
    "/users",
    "/admin/users",
    "/",
    "/__vibesec_nonexistent__/%ff",
    "/api/items",
    "/items",
    "/api/orders",
    "/orders",
    "/api/documents",
    "/documents",
    "/fetch",
    "/api/fetch",
    "/import",
    "/api/import",
    "/proxy",
    "/url",
    "/login",
    "/chat",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/jwks.json",
)


def _make_jwt(header: dict, payload: dict, sig: str = "sig") -> str:
    h = g5.b64url(json.dumps(header).encode("utf-8"))
    p = g5.b64url(json.dumps(payload).encode("utf-8"))
    return f"{h}.{p}.{sig}"


def _ssrf_fetch_routes(handler) -> dict:
    """為 FakeTargetTransport 展開 /fetch 的 GET query 與 POST 路由鍵。"""
    targets = (
        "http://169.254.169.254/latest/meta-data/",
        f"{AUTHORIZED_URL}/openapi.json",
    )
    routes: dict = {("POST", "/fetch"): handler, "/fetch?vibesec_unrelated=x": handler}
    for param in ("url", "uri", "target", "endpoint"):
        for dest in targets:
            routes[f"/fetch?{urllib.parse.urlencode({param: dest})}"] = handler
    return routes


class PreProbeAndContractTests(unittest.TestCase):
    def test_no_mutable_module_globals_and_rule_control_covers_catalog(self):
        legacy_globals = (
            "URL",
            "TA",
            "TB",
            "HAS_A",
            "HAS_B",
            "POLICY",
            "REPORTS",
            "results",
            "rules",
            "coverage",
            "coverage_reasons",
            "JWKS_SKIPPED",
            "OPENER",
        )
        for name in legacy_globals:
            self.assertFalse(hasattr(g5, name), f"不應殘留模組層可變全域或私有 opener：{name}")
        self.assertNotIn("_recorded_coverage", g5.G5Outcome.__dataclass_fields__, "G5Outcome 不應含私有內部欄位")

        cwe_map = yaml.safe_load((REPO_ROOT / "config/catalogs/cwe-map.yaml").read_text(encoding="utf-8")) or {}
        g5_rules = {rid for rid in (cwe_map.get("rules") or {}) if rid.startswith("vibesec.g5.")}
        self.assertEqual(set(g5.RULE_CONTROL.keys()), g5_rules)
        # rate_limit_llm 共用 vibesec.g5.missing-rate-limit（不新增規則，#447）
        self.assertEqual(set(g5.RULE_CONTROL.values()) | {"rate_limit_llm"}, set(g5.CHECKS))
        # 依賴宣告的檢查與探針的檢查是同一組（target_profile 不 import 探針，兩邊各寫一份，在這裡核對）
        self.assertEqual(tp.DECLARABLE_CHECKS, g5.CHECKS)

    def test_whitespace_only_probe_tokens_are_normalized_to_absent(self):
        toks = g5.ProbeTokens(token_a="  \n\t ", token_b="")
        self.assertIsNone(toks.token_a)
        self.assertIsNone(toks.token_b)
        self.assertFalse(toks.has_a)
        self.assertFalse(toks.has_b)

        with tree_copy("mode: shadow") as root:
            out = g5.run_probes(
                g5.G5Request(target_url="http://unauthorized.example", policy_root=root, tokens=toks),
                transport=fakes.FakeTargetTransport(),
            )
        self.assertIn("has_a=False, has_b=False", out.gate["status_reason"])

    def test_missing_target_url_and_unreadable_policy_fail_closed_with_zero_requests(self):
        transport = fakes.FakeTargetTransport({("GET", "/openapi.json"): (200, {})})
        declared_order = [*g5.CHECKS, *g5.ZAP_SCANS]

        with tree_copy("mode: shadow") as shadow_tree, tree_copy("") as modeless_tree:
            missing = g5.run_probes(g5.G5Request(target_url=None, policy_root=shadow_tree), transport=transport)
            self.assertIsNone(missing.sarif)
            self.assertEqual(missing.findings, ())
            self.assertEqual(missing.gate["status"], "incomplete")
            self.assertEqual(missing.gate["mode"], "shadow")
            self.assertIn("VIBESEC_TARGET_URL 未設定；未送出任何探針", missing.gate["status_reason"])
            self.assertEqual(
                [(c["control_id"], c["state"]) for c in missing.gate["coverage"]],
                [(k, "untested") for k in declared_order],
            )
            self.assertEqual(
                missing.gate["tools"],
                [gate_result.tool(g5.TOOL_NAME, "missing", version=g5.TOOL_VERSION, exit_code=0, output_ref=g5.SARIF_REF)],
            )
            self.assertEqual(list(GATE_SCHEMA.iter_errors(missing.gate)), [])

            missing_modeless = g5.run_probes(g5.G5Request(target_url="", policy_root=modeless_tree), transport=transport)
            self.assertEqual(missing_modeless.gate["mode"], "enforce")
            self.assertTrue(missing_modeless.gate["status_reason"].startswith("VIBESEC_TARGET_URL 未設定；未送出任何探針"))

            unreadable_mode = g5.run_probes(
                g5.G5Request(target_url=AUTHORIZED_URL, policy_root=modeless_tree),
                transport=transport,
            )
            self.assertIsNone(unreadable_mode.sarif)
            self.assertEqual(unreadable_mode.gate["status"], "incomplete")
            self.assertEqual(unreadable_mode.gate["mode"], "enforce")
            self.assertIn(POLICY_UNREADABLE, unreadable_mode.gate["status_reason"])
            self.assertIn("未送出任何探針", unreadable_mode.gate["status_reason"])
            self.assertEqual([c["control_id"] for c in unreadable_mode.gate["coverage"]], declared_order)
            self.assertEqual(
                unreadable_mode.gate["tools"],
                [gate_result.tool(g5.TOOL_NAME, "error", version=g5.TOOL_VERSION)],
            )

        with broken_policy_root() as broken_root:
            broken = g5.run_probes(g5.G5Request(target_url=AUTHORIZED_URL, policy_root=broken_root), transport=transport)
            self.assertIsNone(broken.sarif)
            self.assertEqual(broken.gate["status"], "incomplete")
            self.assertEqual(broken.gate["findings_count"], {"blocking": 0, "advisory": 0})
            self.assertEqual([c["control_id"] for c in broken.gate["coverage"]], declared_order)
            self.assertTrue(
                all(
                    c["state"] == "untested" and (c["reason"] or "").startswith(POLICY_UNREADABLE + "（")
                    for c in broken.gate["coverage"]
                )
            )
            self.assertEqual(list(GATE_SCHEMA.iter_errors(broken.gate)), [])

        self.assertEqual(transport.calls, [])

    def test_rejected_url_unreachable_target_mode_isolation_and_zap_subresult_merge(self):
        transport = fakes.FakeTargetTransport({("GET", "/openapi.json"): (200, {})})

        with tree_copy("mode: enforce") as enforce_tree, mock.patch.dict(os.environ, {"VIBESEC_MODE": "shadow"}):
            denied = g5.run_probes(
                g5.G5Request(target_url="http://unauthorized.example", policy_root=enforce_tree),
                transport=transport,
            )
        self.assertEqual(denied.gate["mode"], "enforce")
        self.assertEqual(denied.gate["status"], "incomplete")
        self.assertIn("目標未通過授權檢查（config/targets.yaml）", denied.gate["status_reason"])
        self.assertEqual([c["control_id"] for c in denied.gate["coverage"]], list(g5.EXEC_ORDER))
        self.assertIsNotNone(denied.sarif)
        self.assertEqual(transport.calls, [])

        zap_payload = {
            "coverage": {
                "zap_api_scan": {"state": "fail", "reason": None},
                "zap_baseline": {"state": "pass", "reason": None},
            },
            "rules": {
                "zap:40018": {
                    "id": "zap:40018",
                    "name": "zap:40018",
                    "shortDescription": {"text": "SQL Injection"},
                    "defaultConfiguration": {"level": "warning"},
                    "properties": {"policy_tier": "advisory"},
                }
            },
            "results": [
                {
                    "ruleId": "zap:40018",
                    "level": "warning",
                    "message": {"text": "ZAP 40018 SQL Injection"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/staging-blackbox.yml"}}}],
                    "properties": {"policy_tier": "advisory", "source": "zap-api-scan"},
                }
            ],
            "tools": [{"name": "zap-api-scan", "state": "ran", "version": "2.16.1", "exit_code": 0}],
        }
        with tree_copy("mode: shadow") as shadow_root:
            dead_transport = fakes.FakeTargetTransport()
            unreachable = g5.run_probes(
                g5.G5Request(target_url=AUTHORIZED_URL, policy_root=shadow_root, zap=zap_payload),
                transport=dead_transport,
            )
            self.assertEqual(len(dead_transport.calls), 1)
            self.assertEqual(unreachable.gate["status"], "incomplete")
            self.assertIn(f"目標 {AUTHORIZED_URL} 無法連線", unreachable.gate["status_reason"])
            self.assertEqual(unreachable.coverage["zap_api_scan"], "fail")
            self.assertEqual(unreachable.coverage["zap_baseline"], "pass")
            self.assertEqual(len(unreachable.findings), 1)
            self.assertEqual(unreachable.findings[0].rule_id, "zap:40018")
            self.assertEqual(unreachable.findings[0].source, "zap-api-scan")
            self.assertEqual([t["name"] for t in unreachable.gate["tools"]], [g5.TOOL_NAME, "zap-api-scan"])
            self.assertEqual(list(GATE_SCHEMA.iter_errors(unreachable.gate)), [])

            # ZAP 子結果缺 policy_tier 或格式損壞時，必須原子性回退並記為 untested（不得硬編預設 advisory 或殘留部分規則）
            for bad_label, bad_zap in (
                (
                    "missing_policy_tier",
                    {
                        **zap_payload,
                        "results": [{"ruleId": "zap:40018", "level": "warning", "message": {"text": "x"}, "properties": {}}],
                    },
                ),
                (
                    "non_dict_result_and_bad_tools",
                    {
                        **zap_payload,
                        "results": ["not-a-dict"],
                        "tools": 123,
                    },
                ),
            ):
                with self.subTest(bad_zap=bad_label):
                    try:
                        bad_out = g5.run_probes(
                            g5.G5Request(target_url="http://unauthorized.example", policy_root=shadow_root, zap=bad_zap),
                            transport=transport,
                        )
                    except Exception as exc:  # noqa: BLE001
                        self.fail(f"損壞的 ZAP 子結果應 fail-closed 轉 untested，實際拋出 {type(exc).__name__}: {exc}")
                    self.assertEqual(bad_out.coverage["zap_api_scan"], "untested")
                    self.assertEqual(bad_out.coverage["zap_baseline"], "untested")
                    self.assertEqual(bad_out.findings, ())
                    self.assertEqual(bad_out.sarif["runs"][0]["results"], [])
                    self.assertEqual(bad_out.sarif["runs"][0]["tool"]["driver"]["rules"], [])

            zap_unavail = g5.run_probes(
                g5.G5Request(target_url="http://unauthorized.example", policy_root=shadow_root, zap=g5.ZapUnavailable("ZAP 缺席")),
                transport=transport,
            )
            self.assertEqual(zap_unavail.control("zap_api_scan")["reason"], "ZAP 缺席")


class _ProbeTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._policy_cm = tree_copy("mode: shadow")
        cls.policy_root = cls._policy_cm.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls._policy_cm.__exit__(None, None, None)

    def _probe(self, overrides=None, *, tokens=g5.ProbeTokens(), policy_root=None):
        routes = {p: (404, {}) for p in _DEFAULT_PATHS}
        if overrides:
            routes.update(overrides)
        transport = fakes.FakeTargetTransport(routes)
        out = g5.run_probes(
            g5.G5Request(
                target_url=AUTHORIZED_URL,
                policy_root=policy_root or self.policy_root,
                tokens=tokens,
            ),
            transport=transport,
        )
        self.assertEqual(list(GATE_SCHEMA.iter_errors(out.gate)), [])
        return out, transport

    @staticmethod
    def _write_checks(root: pathlib.Path, checks: dict, origin: str = AUTHORIZED_URL, **lists) -> None:
        """把 root 的受測服務宣告換成只有 origin 一筆、內容為 checks（lists：目標層級的 api_paths、jwt_paths）。"""
        doc = {"targets": {origin: {"name": "test-target", **lists, "checks": checks}}}
        (root / tp.PROFILE_REL).write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")


class SurfaceAndSsrfProbeTests(_ProbeTestBase):
    def test_swagger_exposed_truth_table(self):
        fail_out, _ = self._probe({"/docs": (200, b"<html>Swagger UI</html>")})
        self.assertEqual(fail_out.coverage["swagger_exposed"], "fail")
        self.assertIn("vibesec.g5.swagger-exposed", {f.rule_id for f in fail_out.findings})

        pass_out, _ = self._probe({"/docs": (404, {}), "/openapi.json": (404, {})})
        self.assertEqual(pass_out.coverage["swagger_exposed"], "pass")
        self.assertNotIn("vibesec.g5.swagger-exposed", {f.rule_id for f in pass_out.findings})

        calls = {"openapi": 0}

        def drop_after_ping(req: tg.TransportRequest):
            if req.url.endswith("/openapi.json") and calls["openapi"] == 0:
                calls["openapi"] += 1
                return (404, {})
            return tg.TransportError(url=req.url, reason="請求失敗（ConnectionResetError）")

        untested_out, _ = self._probe(
            {p: drop_after_ping for p in ("/openapi.json", "/docs", "/redoc", "/swagger", "/swagger.json")}
        )
        self.assertEqual(untested_out.coverage["swagger_exposed"], "untested")
        self.assertIn("請求失敗", untested_out.control("swagger_exposed")["reason"])

        # 宣告的 5 條 doc_paths：每一條都要有回應才 pass，原因寫出條數；只要一條請求失敗就是 untested
        self.assertIn("5 條", pass_out.control("swagger_exposed")["reason"] or "")
        one_drop, _ = self._probe({"/swagger.json": tg.TransportError(url="x", reason="請求失敗（TimeoutError）")})
        self.assertEqual(one_drop.coverage["swagger_exposed"], "untested")
        self.assertIn("/swagger.json", one_drop.control("swagger_exposed")["reason"])

    def test_graphql_introspection_truth_table(self):
        cases = (
            ("fail_schema", (200, {"data": {"__schema": {"types": []}}}), "fail"),
            ("pass_disabled_400", (400, {"errors": [{"message": "introspection disabled"}]}), "pass"),
            ("pass_data_without_schema", (200, {"data": {"viewer": None}}), "pass"),
            ("untested_404", (404, {}), "untested"),
            ("untested_405", (405, {}), "untested"),
            ("untested_401", (401, {}), "untested"),
            ("untested_html_200", (200, b"<html></html>", {"Content-Type": "text/html"}), "untested"),
            ("untested_drop", tg.TransportError(url=f"{AUTHORIZED_URL}/graphql", reason="請求失敗（TimeoutError）"), "untested"),
        )
        for label, spec, want in cases:
            with self.subTest(case=label):
                out, _ = self._probe({("POST", "/graphql"): spec})
                self.assertEqual(out.coverage["graphql_introspection"], want)
                if want in ("untested", "not_applicable"):
                    self.assertTrue(out.control("graphql_introspection")["reason"])

    def test_cors_reflect_origin_truth_table_blocking_precedence_and_off_origin_bearer_guard(self):
        reflect_hdrs = {
            "Access-Control-Allow-Origin": "https://vibesec-cors-probe.invalid",
            "Access-Control-Allow-Credentials": "true",
        }
        fail_out, _ = self._probe({"/me": (200, {}, reflect_hdrs)})
        self.assertEqual(fail_out.coverage["cors_reflect_origin"], "fail")
        self.assertEqual(fail_out.gate["status"], "fail")
        self.assertGreaterEqual(fail_out.gate["findings_count"]["blocking"], 1)
        self.assertIn("另有未完成項目", fail_out.gate["status_reason"])

        # 只有 2xx 採計（#492）：/me 回 200、沒有反射 → pass；其餘 11 條回 404，不採計並寫進原因
        pass_out, _ = self._probe({"/me": (200, {"id": 1})})
        self.assertEqual(pass_out.coverage["cors_reflect_origin"], "pass")
        reason = pass_out.control("cors_reflect_origin")["reason"] or ""
        self.assertIn("1 條", reason)
        self.assertIn("另有 11 條不採計", reason)
        self.assertIn("/api/me（HTTP 404）", reason)

        # 以前 404、401 也算回應、記 pass；輸入沒有到達 handler，不能證明沒有反射 → untested，原因列出路徑與狀態碼
        for label, routes in (("all_404", {"/": (404, {})}), ("401_and_404", {"/me": (401, {})}),
                              ("5xx", {p: (502, {}) for p in ("/me", "/", "/users")})):
            with self.subTest(case=label):
                out, _ = self._probe(routes)
                self.assertEqual(out.coverage["cors_reflect_origin"], "untested")
                self.assertIn("沒有一條回 2xx", out.control("cors_reflect_origin")["reason"])
                self.assertIn("/me（HTTP", out.control("cors_reflect_origin")["reason"])
        # 命中不受採計限制：404 頁面上反射 Origin 且帶 credentials 仍是 fail
        hit_404, _ = self._probe({"/api/me": (404, {}, reflect_hdrs)})
        self.assertEqual(hit_404.coverage["cors_reflect_origin"], "fail")

        untested_out, _ = self._probe({"/chat": tg.TransportError(url="x", reason="請求失敗（TimeoutError）")})
        self.assertEqual(untested_out.coverage["cors_reflect_origin"], "untested")
        self.assertIn("/chat", untested_out.control("cors_reflect_origin")["reason"])

        # 宣告的 protected_paths 含非同源路徑：schema 不接受 → 宣告檔無效，探針一個請求都不送（不會外洩 Bearer 憑證）
        for bad in ("http://evil.example/api", "@evil.example/api", "//evil.example/api"):
            with self.subTest(off_origin=bad), tree_copy("mode: shadow") as custom_root:
                self._write_checks(custom_root, {"session_check": {"protected_paths": [bad, "/me"]}})
                cors_out, transport = self._probe(
                    {"/me": (401, {})},
                    tokens=g5.ProbeTokens(token_a="tok-cors-sensitive"),
                    policy_root=custom_root,
                )
                self.assertEqual(cors_out.gate["status"], "incomplete")
                self.assertEqual(transport.calls, [])

    def test_debug_stacktrace_truth_table(self):
        # 對宣告的每條 api_path 送型別混淆的 JSON（POST）；不再打不存在的路徑，也不讀 /openapi.json 找端點
        def post_only(resp):
            return lambda req: resp if req.method == "POST" else (404, {})

        fail_out, transport = self._probe({"/chat": post_only((500, b'Traceback (most recent call last):\n  boom'))})
        self.assertEqual(fail_out.coverage["debug_stacktrace"], "fail")
        self.assertIn("vibesec.g5.debug-stacktrace", {f.rule_id for f in fail_out.findings})
        chat_posts = [c for c in transport.calls
                      if c.method == "POST" and c.url.endswith("/chat")
                      and json.loads(c.body) == dict(g5.STACKTRACE_PROBE_BODY)]
        self.assertEqual(len(chat_posts), 1)
        self.assertEqual(json.loads(chat_posts[0].body), {"query": 0, "message": 0, "input": 0, "id": 0})
        self.assertFalse(any("__vibesec_nonexistent__" in c.url for c in transport.calls))

        # 2xx、400、422、500 採計（#492）：/chat 回 422 驗證錯誤或通用的 500、沒有 stack trace → pass；其餘 11 條回 404，不採計
        # （修補過的靶場就是這樣：型別混淆讓 /chat 出錯，只回 {"error": "internal error"}）
        for status in (200, 400, 422, 500):
            with self.subTest(counted=status):
                pass_out, _ = self._probe({"/chat": post_only((status, {"detail": "invalid type"}))})
                self.assertEqual(pass_out.coverage["debug_stacktrace"], "pass")
                reason = pass_out.control("debug_stacktrace")["reason"] or ""
                self.assertIn("另有 11 條不採計", reason)

        # 以前 502／503（沒有 stack trace）與 404 都算回應、記 pass → 現在沒有一條採計，untested
        for label, routes in (("502_no_trace", {"/chat": post_only((502, {"error": "bad gateway"}))}),
                              ("503_no_trace", {"/chat": post_only((503, {}))}),
                              ("all_404", {}), ("401", {"/chat": post_only((401, {}))}),
                              ("405", {"/chat": post_only((405, {}))})):
            with self.subTest(case=label):
                out, _ = self._probe(routes)
                self.assertEqual(out.coverage["debug_stacktrace"], "untested")
                self.assertIn("沒有一條回 2xx、400、422 或 500", out.control("debug_stacktrace")["reason"])
                self.assertNotIn("vibesec.g5.debug-stacktrace", {f.rule_id for f in out.findings})
        # 有 stack trace 不論狀態碼都是命中（例如 400 的錯誤頁也帶 traceback）
        trace400, _ = self._probe({"/chat": post_only((400, b'File "/app/main.py", line 3'))})
        self.assertEqual(trace400.coverage["debug_stacktrace"], "fail")

        drop = tg.TransportError(url="x", reason="請求失敗（ConnectionResetError）")
        drop_out, _ = self._probe({"/chat": lambda req: drop if req.method == "POST" else (404, {})})
        self.assertEqual(drop_out.coverage["debug_stacktrace"], "untested")
        self.assertIn("/chat", drop_out.control("debug_stacktrace")["reason"])

    def test_ssrf_metadata_and_loopback_canary_truth_table(self):
        def meta_vuln(req: tg.TransportRequest):
            raw = urllib.parse.unquote(req.url) + (req.body or b"").decode("utf-8", "replace")
            if "169.254.169.254" in raw:
                return (200, b"ami-id: ami-12345678")
            return (404, {})

        meta_out, _ = self._probe(_ssrf_fetch_routes(meta_vuln))
        self.assertEqual(meta_out.coverage["ssrf_metadata"], "fail")
        self.assertIn("vibesec.g5.ssrf-metadata", {f.rule_id for f in meta_out.findings})

        def echo_only(req: tg.TransportRequest):
            raw = urllib.parse.unquote(req.url) + (req.body or b"").decode("utf-8", "replace")
            if "169.254.169.254" in raw:
                return (200, {"requested": "http://169.254.169.254/latest/meta-data/"})
            return (404, {})

        echo_out, _ = self._probe(_ssrf_fetch_routes(echo_only))
        self.assertEqual(echo_out.coverage["ssrf_metadata"], "untested")
        self.assertIn("未見 metadata 內容", echo_out.control("ssrf_metadata")["reason"])

        def internal_vuln(req: tg.TransportRequest):
            raw = urllib.parse.unquote(req.url) + (req.body or b"").decode("utf-8", "replace")
            if "127.0.0.1:8000/openapi.json" in raw:
                return (200, b'{"openapi":"3.1.0"}')
            if "url=" in req.url or '"url"' in raw:
                return (403, {"detail": "metadata blocked"})
            return (422, {"detail": "missing url"})

        internal_out, _ = self._probe(_ssrf_fetch_routes(internal_vuln))
        self.assertEqual(internal_out.coverage["ssrf_metadata"], "fail")
        self.assertIn("vibesec.g5.ssrf-internal-fetch", {f.rule_id for f in internal_out.findings})

        blind_400, _ = self._probe(_ssrf_fetch_routes(lambda _req: (400, {"detail": "bad request"})))
        self.assertEqual(blind_400.coverage["ssrf_metadata"], "untested")

        def targeted_block(req: tg.TransportRequest):
            body_txt = (req.body or b"").decode("utf-8", "replace")
            if "url=" in req.url or '"url"' in body_txt:
                return (400, {"detail": "private IP disallowed"})
            return (422, {"detail": "missing url"})

        pass_out, transport = self._probe(_ssrf_fetch_routes(targeted_block))
        self.assertEqual(pass_out.coverage["ssrf_metadata"], "pass")
        self.assertIn("1 個", pass_out.control("ssrf_metadata")["reason"] or "")
        # 靶場宣告的候選端點只有 GET /fetch 的 url：不再猜其他端點、參數與方法
        self.assertEqual({urllib.parse.urlsplit(c.url).path for c in transport.calls if "fetch" in c.url}, {"/fetch"})
        self.assertFalse(any(c.method == "POST" and c.url.endswith("/fetch") for c in transport.calls))
        self.assertFalse(any("uri=" in c.url or "target=" in c.url for c in transport.calls))

        # 兩個宣告的候選：一個明確拒絕、一個 404 → 每一筆都要驗過才 pass，所以是 untested
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"ssrf_metadata": {"candidates": [
                {"path": "/fetch", "method": "GET", "param": "url"},
                {"path": "/import", "method": "POST", "param": "src"}]}})
            two, tx = self._probe({**_ssrf_fetch_routes(targeted_block), ("POST", "/import"): (404, {})},
                                  policy_root=root)
        self.assertEqual(two.coverage["ssrf_metadata"], "untested")
        self.assertIn("/import", two.control("ssrf_metadata")["reason"])
        import_posts = [json.loads(c.body) for c in tx.calls if c.method == "POST" and c.url.endswith("/import")]
        self.assertIn({"src": "http://169.254.169.254/latest/meta-data/"}, import_posts)


class AuthBolaSessionRateLimitProbeTests(_ProbeTestBase):
    def test_jwt_alg_none_truth_table(self):
        legit = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"})

        def me_handler(mode: str):
            def handle(req: tg.TransportRequest):
                auth = req.headers.get("Authorization") or ""
                if mode == "no_protected":
                    return (404, {})
                if auth == f"Bearer {legit}":
                    return (200, {"id": "u1"})
                if auth.startswith("Bearer ") and auth.endswith("."):
                    return (200, {"id": "u1"}) if mode == "accepts" else ((500, {}) if mode == "err500" else (401, {}))
                return (401, {})

            return handle

        for mode, want in (("accepts", "fail"), ("rejects", "pass"), ("no_protected", "untested"), ("err500", "untested")):
            with self.subTest(mode=mode):
                out, _ = self._probe({"/me": me_handler(mode)}, tokens=g5.ProbeTokens(token_a=legit))
                self.assertEqual(out.coverage["jwt_alg_none"], want)
                if want == "untested":
                    self.assertTrue(out.control("jwt_alg_none")["reason"])
                if want == "fail":
                    self.assertIn("vibesec.g5.jwt-alg-none", {f.rule_id for f in out.findings})

    def test_jwt_not_applicable_and_precedence(self):
        # 帳號 A 的 token 不是三段格式 → jwt_* 記 not_applicable，不送 JWT 探針
        out, tx = self._probe({"/me": (200, {"id": 1})}, tokens=g5.ProbeTokens(token_a="opaque-session-id"))
        for cid in ("jwt_alg_none", "jwt_alg_confusion"):
            self.assertEqual(out.coverage[cid], "not_applicable")
            self.assertIn("提供的 token 不是 JWT", out.control(cid)["reason"])
        self.assertFalse(any("jwks" in c.url or "openid" in c.url for c in tx.calls))

        # 宣告也寫了 not_applicable：以宣告為準
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"jwt_alg_none": {"not_applicable": "只接受 session cookie"},
                                      "jwt_alg_confusion": {"not_applicable": "只接受 session cookie"}},
                               jwt_paths=["/me"])
            declared, _ = self._probe(tokens=g5.ProbeTokens(token_a="opaque-session-id"), policy_root=root)
            for cid in ("jwt_alg_none", "jwt_alg_confusion"):
                self.assertEqual(declared.coverage[cid], "not_applicable")
                self.assertIn("只接受 session cookie", declared.control(cid)["reason"])

            # 沒宣告 jwt_paths：token 不是 JWT 仍記 not_applicable；token 是 JWT 則記未宣告
            self._write_checks(root, {})
            opaque, _ = self._probe(tokens=g5.ProbeTokens(token_a="opaque-session-id"), policy_root=root)
            self.assertEqual(opaque.coverage["jwt_alg_none"], "not_applicable")
            jwt_tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"})
            undeclared, _ = self._probe(tokens=g5.ProbeTokens(token_a=jwt_tok), policy_root=root)
            for cid in ("jwt_alg_none", "jwt_alg_confusion"):
                self.assertEqual(undeclared.coverage[cid], "untested")
                self.assertIn("未宣告", undeclared.control(cid)["reason"])

        # 缺 token：untested
        no_tok, _ = self._probe()
        self.assertEqual(no_tok.coverage["jwt_alg_none"], "untested")
        self.assertIn("缺帳號 A 的 token", no_tok.control("jwt_alg_none")["reason"])

    def test_jwt_alg_confusion_truth_table_and_oidc_interception(self):
        hs_tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"})
        na_out, _ = self._probe(tokens=g5.ProbeTokens(token_a=hs_tok))
        self.assertEqual(na_out.coverage["jwt_alg_confusion"], "not_applicable")
        self.assertIn("HS*", na_out.control("jwt_alg_confusion")["reason"])

        rsa_n = (0xC0DE_1234_5678_90AB << 512) | 0x1111
        rsa_e = 65537
        pem = g5._spki_pem(rsa_n, rsa_e)
        jwk = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "k-rsa",
                    "n": g5.b64url(rsa_n.to_bytes((rsa_n.bit_length() + 7) // 8, "big")),
                    "e": g5.b64url(rsa_e.to_bytes(3, "big")),
                }
            ]
        }
        rs_tok = _make_jwt({"alg": "RS256", "typ": "JWT", "kid": "k-rsa"}, {"sub": "alice"})
        _, p_b64, _ = rs_tok.split(".")
        hs_hdr = g5.b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        expected_sig = g5.b64url(hmac.new(pem, f"{hs_hdr}.{p_b64}".encode("utf-8"), hashlib.sha256).digest())
        expected_forged = f"{hs_hdr}.{p_b64}.{expected_sig}"

        # 透過同源 OIDC jwks_uri 取得公鑰後，涵蓋 fail、pass 與端點 500／無受保護端點的 untested
        for mode, want in (("accepts", "fail"), ("rejects", "pass"), ("forged_500", "untested"), ("no_protected", "untested")):
            with self.subTest(rsa_mode=mode):
                def me_rsa(req: tg.TransportRequest, cur=mode):
                    if cur == "no_protected":
                        return (404, {})
                    auth = req.headers.get("Authorization") or ""
                    if auth == f"Bearer {rs_tok}":
                        return (200, {"sub": "alice"})
                    if auth == f"Bearer {expected_forged}":
                        return (200, {"sub": "alice"}) if cur == "accepts" else ((500, {}) if cur == "forged_500" else (401, {}))
                    return (401, {})

                out, _ = self._probe(
                    {
                        "/.well-known/openid-configuration": (200, {"jwks_uri": f"{AUTHORIZED_URL}/custom-jwks"}),
                        "/custom-jwks": (200, jwk),
                        "/me": me_rsa,
                    },
                    tokens=g5.ProbeTokens(token_a=rs_tok),
                )
                self.assertEqual(out.coverage["jwt_alg_confusion"], want)
                if want == "untested":
                    self.assertTrue(out.control("jwt_alg_confusion")["reason"])
                if want == "fail":
                    self.assertIn("vibesec.g5.jwt-alg-confusion", {f.rule_id for f in out.findings})

        # OIDC jwks_uri 指向非同源位址：傳輸層收到 0 筆跨來源呼叫，記為 untested 且 note 不列入 findings
        off_oidc, transport = self._probe(
            {"/.well-known/openid-configuration": (200, {"jwks_uri": "http://evil.example/jwks.json"})},
            tokens=g5.ProbeTokens(token_a=rs_tok),
        )
        self.assertEqual(off_oidc.coverage["jwt_alg_confusion"], "untested")
        self.assertIn("非授權來源", off_oidc.control("jwt_alg_confusion")["reason"])
        self.assertTrue(all("evil.example" not in c.url for c in transport.calls))
        self.assertNotIn("vibesec.g5.jwt-alg-confusion", {f.rule_id for f in off_oidc.findings})
        sarif_levels = [
            r["level"] for r in off_oidc.sarif["runs"][0]["results"] if r["ruleId"] == "vibesec.g5.jwt-alg-confusion"
        ]
        self.assertEqual(sarif_levels, ["note"])

    def test_bola_idor_truth_table(self):
        toks = g5.ProbeTokens(token_a="tok-alice", token_b="tok-bob")
        marker = "OWNED-BY-ALICE"

        def resource(a_resp, b_resp):
            def handle(req: tg.TransportRequest):
                auth = req.headers.get("Authorization")
                if auth == "Bearer tok-alice":
                    return a_resp
                if auth == "Bearer tok-bob":
                    return b_resp
                return (401, {})
            return handle

        alice_doc = (200, {"owner": "alice", "secret": marker})
        cases = (
            # (標籤, 宣告的資源, 路由, 期望狀態, 原因須含)
            ("one_403_one_a500_is_untested",
             [{"path": "/r/1", "owner": "account_a"}, {"path": "/r/2", "owner": "account_a"}],
             {"/r/1": resource(alice_doc, (403, {})), "/r/2": resource((500, {}), (403, {}))},
             "untested", "/r/2"),
            ("a_200_without_marker_is_untested",
             [{"path": "/r/1", "owner": "account_a", "owner_marker": marker}],
             {"/r/1": resource((200, {"owner": "someone-else"}), (403, {}))},
             "untested", "owner_marker"),
            ("b_200_with_marker_is_fail",
             [{"path": "/r/1", "owner": "account_a", "owner_marker": marker}],
             {"/r/1": resource(alice_doc, alice_doc)},
             "fail", None),
            ("b_200_without_marker_declared_is_fail",
             [{"path": "/r/1", "owner": "account_a"}],
             {"/r/1": resource(alice_doc, (200, {"owner": "bob"}))},
             "fail", None),
            ("b_200_lacking_declared_marker_is_untested",
             [{"path": "/r/1", "owner": "account_a", "owner_marker": marker}],
             {"/r/1": resource(alice_doc, (200, {"owner": "bob"}))},
             "untested", "owner_marker"),
            ("b_500_is_untested",
             [{"path": "/r/1", "owner": "account_a"}],
             {"/r/1": resource(alice_doc, (500, {}))},
             "untested", "/r/1"),
            ("all_verified_is_pass",
             [{"path": "/r/1", "owner": "account_a", "owner_marker": marker}, {"path": "/r/2", "owner": "account_a"},
              {"path": "/r/3", "owner": "account_a"}],
             {"/r/1": resource(alice_doc, (403, {})), "/r/2": resource(alice_doc, (401, {})),
              "/r/3": resource(alice_doc, (404, {}))},
             "pass", "3 筆"),
            ("fail_wins_over_untested",
             [{"path": "/r/1", "owner": "account_a"}, {"path": "/r/2", "owner": "account_a"}],
             {"/r/1": resource((500, {}), (500, {})), "/r/2": resource(alice_doc, alice_doc)},
             "fail", None),
        )
        for label, resources, routes, want, reason_has in cases:
            with self.subTest(case=label), tree_copy("mode: shadow") as root:
                self._write_checks(root, {"bola_idor": {"resources": resources}})
                out, _ = self._probe(routes, tokens=toks, policy_root=root)
                self.assertEqual(out.coverage["bola_idor"], want)
                rules = {f.rule_id for f in out.findings}
                if want == "fail":
                    self.assertIn("vibesec.g5.bola-cross-account", rules)
                else:
                    self.assertNotIn("vibesec.g5.bola-cross-account", rules)
                if reason_has:
                    self.assertIn(reason_has, out.control("bola_idor")["reason"] or "")

        # 缺任一個 token：untested，不送 BOLA 請求
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"bola_idor": {"resources": [{"path": "/r/1", "owner": "account_a"}]}})
            single_tok, tx = self._probe({"/r/1": resource(alice_doc, alice_doc)},
                                         tokens=g5.ProbeTokens(token_a="tok-alice"), policy_root=root)
        self.assertEqual(single_tok.coverage["bola_idor"], "untested")
        self.assertNotIn("/r/1", {urllib.parse.urlsplit(c.url).path for c in tx.calls})

    def test_bola_idor_lab_declaration(self):
        # 靶場的宣告（config/target-profiles.yaml）：/users/1/notes，擁有者 A，marker SECRET-ALICE-NOTE
        toks = g5.ProbeTokens(token_a="tok-alice", token_b="tok-bob")
        notes = (200, {"id": 1, "username": "alice", "notes": [{"body": "SECRET-ALICE-NOTE: x"}]})

        def lab(bob):
            return {"/users/1/notes": lambda req: notes if req.headers.get("Authorization") == "Bearer tok-alice" else bob}

        vuln, _ = self._probe(lab(notes), tokens=toks)
        self.assertEqual(vuln.coverage["bola_idor"], "fail")
        patched, _ = self._probe(lab((403, {"detail": "無權存取他人資源"})), tokens=toks)
        self.assertEqual(patched.coverage["bola_idor"], "pass")
        self.assertIn("1 筆", patched.control("bola_idor")["reason"])

    def test_session_check_truth_table(self):
        fail_out, _ = self._probe({"/me": (401, {}), "/users": (401, {}), "/admin/users": (200, [])})
        self.assertEqual(fail_out.coverage["session_check"], "fail")
        self.assertIn("vibesec.g5.missing-session-check", {f.rule_id for f in fail_out.findings})

        pass_out, _ = self._probe({"/me": (401, {}), "/users": (403, {}), "/admin/users": (401, {})})
        self.assertEqual(pass_out.coverage["session_check"], "pass")

        untested_404, _ = self._probe({"/me": (401, {}), "/users": (404, {}), "/admin/users": (401, {})})
        self.assertEqual(untested_404.coverage["session_check"], "untested")
        self.assertIn("回應非 401/403", untested_404.control("session_check")["reason"])

        self.assertIn("3 條", pass_out.control("session_check")["reason"])

        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {})
            undeclared, tx = self._probe(policy_root=root)
            self.assertEqual(undeclared.coverage["session_check"], "untested")
            self.assertIn("未宣告", undeclared.control("session_check")["reason"])
            self.assertFalse({"/users", "/admin/users"} & {urllib.parse.urlsplit(c.url).path for c in tx.calls})

    def test_declared_paths_drive_session_and_cors(self):
        # session_check 讀 protected_paths；cors_reflect_origin 只讀目標層級的 api_paths（PR 2 起不再沿用 protected_paths）
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"session_check": {"protected_paths": ["/me", "/billing"]}}, api_paths=["/billing"])
            pass_out, tx = self._probe({"/me": (401, {}), "/billing": (403, {})}, policy_root=root)
            self.assertEqual(pass_out.coverage["session_check"], "pass")
            self.assertIn("http://127.0.0.1:8000/billing", {c.url for c in tx.calls})

            fail_out, _ = self._probe({"/me": (401, {}), "/billing": (200, {"ok": True})}, policy_root=root)
            self.assertEqual(fail_out.coverage["session_check"], "fail")
            self.assertIn("vibesec.g5.missing-session-check", {f.rule_id for f in fail_out.findings})

            cors_out, _ = self._probe(
                {
                    "/me": (404, {}),
                    "/billing": lambda req: (
                        200,
                        {},
                        {
                            "Access-Control-Allow-Origin": req.headers.get("Origin", ""),
                            "Access-Control-Allow-Credentials": "true",
                        },
                    ),
                },
                policy_root=root,
            )
            self.assertEqual(cors_out.coverage["cors_reflect_origin"], "fail")
            self.assertIn("/billing", next(f.message for f in cors_out.findings
                                           if f.rule_id == "vibesec.g5.cors-reflect-origin"))

    def test_rate_limit_truth_table(self):
        fail_out, _ = self._probe({("POST", "/login"): (401, {"detail": "bad credentials"})})
        self.assertEqual(fail_out.coverage["rate_limit"], "fail")
        self.assertIn("vibesec.g5.missing-rate-limit", {f.rule_id for f in fail_out.findings})

        counter = {"n": 0}

        def throttled(_req: tg.TransportRequest):
            counter["n"] += 1
            return (429, {"detail": "slow down"}) if counter["n"] > 10 else (401, {"detail": "bad credentials"})

        pass_out, _ = self._probe({("POST", "/login"): throttled})
        self.assertEqual(pass_out.coverage["rate_limit"], "pass")

        no_login, _ = self._probe({("POST", "/login"): (404, {})})
        self.assertEqual(no_login.coverage["rate_limit"], "untested")
        self.assertIn("POST /login", no_login.control("rate_limit")["reason"])

        # 送出的帳號固定是 vibesec-probe，密碼每次隨機；宣告裡不放任何真實帳密
        _, tx = self._probe({("POST", "/login"): (401, {})})
        bodies = [json.loads(c.body) for c in tx.calls if c.method == "POST" and c.url.endswith("/login")
                  and "username" in json.loads(c.body)]
        self.assertEqual(len(bodies), 25)
        self.assertEqual({b["username"] for b in bodies}, {"vibesec-probe"})
        self.assertEqual(len({b["password"] for b in bodies}), 25)

        # form 格式、自訂欄位名稱與路徑
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"rate_limit": {"path": "/auth/signin", "method": "POST", "format": "form",
                                                     "username_field": "user", "password_field": "pw"}})
            form_out, tx = self._probe({("POST", "/auth/signin"): (401, {})}, policy_root=root)
        self.assertEqual(form_out.coverage["rate_limit"], "fail")
        signin = [c for c in tx.calls if c.url.endswith("/auth/signin")]
        self.assertEqual(len(signin), 25)
        self.assertEqual(signin[0].headers.get("Content-Type"), "application/x-www-form-urlencoded")
        form = urllib.parse.parse_qs(signin[0].body.decode())
        self.assertEqual(form["user"], ["vibesec-probe"])
        self.assertTrue(form["pw"][0])

        dropped_login, _ = self._probe(
            {
                ("POST", "/login"): tg.TransportError(
                    url=f"{AUTHORIZED_URL}/login",
                    reason="請求失敗（ConnectionResetError）",
                )
            }
        )
        self.assertEqual(dropped_login.coverage["rate_limit"], "untested")
        self.assertIn("請求全部失敗", dropped_login.control("rate_limit")["reason"])

    def test_cli_main_removes_stale_sarif_and_handles_empty_token_files(self):
        cwd0 = os.getcwd()
        env0 = dict(os.environ)
        try:
            with broken_policy_root() as broken_root, tempfile.TemporaryDirectory() as d:
                os.chdir(d)
                (pathlib.Path(d) / "reports").mkdir()
                stale = pathlib.Path(d) / "reports/g5-api-probes.sarif"
                stale.write_text('{"stale": true}', encoding="utf-8")
                os.environ.clear()
                os.environ.update(
                    {
                        "VIBESEC_TARGET_URL": "http://unauthorized.example",
                        "VIBESEC_CONFIG": str(broken_root / "vibesec.yaml"),
                    }
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = g5.main()
                self.assertEqual(rc, 0)
                self.assertFalse(stale.exists())
                gate = json.loads((pathlib.Path(d) / "reports/g5-gate.json").read_text(encoding="utf-8"))
                self.assertEqual(gate["status"], "incomplete")
                self.assertEqual(list(GATE_SCHEMA.iter_errors(gate)), [])

            with tempfile.TemporaryDirectory() as d:
                os.chdir(d)
                (pathlib.Path(d) / "a").write_text("   \n", encoding="utf-8")
                os.environ.clear()
                os.environ.update(
                    {
                        "VIBESEC_TARGET_URL": "http://unauthorized.example",
                        "VIBESEC_CONFIG": str( self.policy_root / "vibesec.yaml"),
                        "VIBESEC_TOKEN_DIR": d,
                        "HAS_A": "true",
                    }
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = g5.main()
                self.assertEqual(rc, 0)
                gate = json.loads((pathlib.Path(d) / "reports/g5-gate.json").read_text(encoding="utf-8"))
                self.assertIn("has_a=False", gate["status_reason"])
        finally:
            os.chdir(cwd0)
            os.environ.clear()
            os.environ.update(env0)



# 舊版 bola_idor／session_check 內建的猜測路徑：沒有宣告時探針不得對這些路徑發出請求
_GUESSED_PATHS = frozenset({
    "/api/items", "/items", "/api/orders", "/orders", "/api/documents", "/documents",
    "/users/1/notes", "/users/1", "/api/users/1", "/users", "/admin/users",
})


class TargetProfileProbeTests(_ProbeTestBase):
    # 帳號 A 的 token 是 JWT 形狀：否則 jwt_* 會記「token 不是 JWT」的 not_applicable，而不是未宣告
    TOKENS = g5.ProbeTokens(token_a=_make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "alice"}), token_b="tok-bob")

    def _guess_routes(self):
        """舊版會從 /me 的 id 推出 /users/1/notes 等路徑：讓這些路徑都回 200，若探針去猜就看得到。"""
        routes = {p: (200, {"id": 1, "items": [{"id": "x1"}]}) for p in _GUESSED_PATHS}
        routes["/me"] = (200, {"id": 1})
        return routes

    @staticmethod
    def _paths(transport) -> set[str]:
        return {urllib.parse.urlsplit(c.url).path for c in transport.calls}

    def test_undeclared_target_is_untested_and_sends_no_guessed_requests(self):
        for label, url in (("other_port", "http://127.0.0.1:8001"), ("other_host", "http://localhost:8000")):
            with self.subTest(target=label):
                transport = fakes.FakeTargetTransport({**{p: (404, {}) for p in _DEFAULT_PATHS}, **self._guess_routes()})
                out = g5.run_probes(g5.G5Request(target_url=url, policy_root=self.policy_root, tokens=self.TOKENS),
                                    transport=transport)
                for cid in g5.CHECKS:
                    self.assertEqual(out.coverage[cid], "untested", cid)
                    self.assertIn("未宣告", out.control(cid)["reason"])
                # 只送連線檢查（GET /），不對任何內建的猜測路徑發出請求
                self.assertEqual([(c.method, urllib.parse.urlsplit(c.url).path) for c in transport.calls], [("GET", "/")])

        # 有宣告但沒列這一項：同樣是未宣告
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"session_check": {"protected_paths": ["/me"]}})
            out, tx = self._probe(self._guess_routes(), tokens=self.TOKENS, policy_root=root)
        self.assertEqual(out.coverage["bola_idor"], "untested")
        self.assertIn("未宣告", out.control("bola_idor")["reason"])
        self.assertFalse(_GUESSED_PATHS & self._paths(tx))

    def test_invalid_profile_file_is_incomplete_with_zero_requests(self):
        def broken_yaml(root):
            (root / tp.PROFILE_REL).write_text("targets: [unclosed", encoding="utf-8")

        def na_without_reason(root):
            self._write_checks(root, {"session_check": {"not_applicable": ""}})

        def missing(root):
            (root / tp.PROFILE_REL).unlink()

        def other_entry_invalid(root):   # 壞的是別的目標那一筆，也一樣不送
            doc = {"targets": {AUTHORIZED_URL: {"name": "ok", "checks": {}},
                               "http://localhost:9000": {"name": "bad", "checks": {"bola_idor": {"resources": []}}}}}
            (root / tp.PROFILE_REL).write_text(yaml.safe_dump(doc), encoding="utf-8")

        def legacy_name_only(root):   # #453：忘了改名，樹裡只有舊檔名 → 無效，不默默讀舊檔
            (root / tp.PROFILE_REL).rename(root / tp.LEGACY_PROFILE_REL)

        for breaker in (broken_yaml, na_without_reason, missing, other_entry_invalid, legacy_name_only):
            with self.subTest(case=breaker.__name__), tree_copy("mode: shadow") as root:
                breaker(root)
                out, tx = self._probe(self._guess_routes(), tokens=self.TOKENS, policy_root=root)
                self.assertEqual(tx.calls, [])
                self.assertEqual(out.gate["status"], "incomplete")
                self.assertIsNone(out.sarif)
                self.assertIn("受測服務宣告", out.gate["status_reason"])
                self.assertIn("未送出任何探針", out.gate["status_reason"])
                self.assertEqual([c["control_id"] for c in out.gate["coverage"]], [*g5.CHECKS, *g5.ZAP_SCANS])
                self.assertTrue(all(c["state"] == "untested" for c in out.gate["coverage"]))

        # 明確傳入的 InvalidProfile 也一樣
        out = g5.run_probes(g5.G5Request(target_url=AUTHORIZED_URL, policy_root=self.policy_root,
                                         profile=tp.InvalidProfile("測試用")), transport=(tx := fakes.FakeTargetTransport()))
        self.assertEqual(out.gate["status"], "incomplete")
        self.assertEqual(tx.calls, [])

    def test_every_check_can_be_declared_not_applicable(self):
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {cid: {"not_applicable": f"理由-{cid}"} for cid in g5.CHECKS})
            out, tx = self._probe(self._guess_routes(), tokens=self.TOKENS, policy_root=root)
        for cid in g5.CHECKS:
            self.assertEqual(out.coverage[cid], "not_applicable", cid)
            self.assertIn(f"理由-{cid}", out.control(cid)["reason"])
        self.assertEqual([urllib.parse.urlsplit(c.url).path for c in tx.calls], ["/"])

    def test_not_applicable_declarations(self):
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"bola_idor": {"not_applicable": "服務沒有多使用者資源"},
                                      "session_check": {"not_applicable": "全部端點都是公開的"}})
            out, tx = self._probe(self._guess_routes(), tokens=self.TOKENS, policy_root=root)
        self.assertEqual(out.coverage["bola_idor"], "not_applicable")
        self.assertIn("服務沒有多使用者資源", out.control("bola_idor")["reason"])
        self.assertEqual(out.coverage["session_check"], "not_applicable")
        self.assertIn("全部端點都是公開的", out.control("session_check")["reason"])
        self.assertFalse(_GUESSED_PATHS & self._paths(tx))

    def test_explicit_profile_overrides_lookup_by_target_origin(self):
        # 評測（run_evals）在隨機埠啟動靶場，明確傳入靶場那筆宣告；探針不再依目標 origin 查宣告
        lab = tp.load_target_profile(self.policy_root, AUTHORIZED_URL)
        self.assertIsInstance(lab, tp.TargetProfile)
        transport = fakes.FakeTargetTransport({p: (404, {}) for p in _DEFAULT_PATHS} | {
            "/users/1/notes": (200, {"notes": "SECRET-ALICE-NOTE"}), "/me": (401, {}), "/users": (401, {}),
            "/admin/users": (401, {})})
        out = g5.run_probes(g5.G5Request(target_url="http://127.0.0.1:45678", policy_root=self.policy_root,
                                         tokens=self.TOKENS, profile=lab), transport=transport)
        self.assertEqual(out.coverage["bola_idor"], "fail")
        self.assertEqual(out.coverage["session_check"], "pass")
        self.assertTrue(all(c.url.startswith("http://127.0.0.1:45678/") for c in transport.calls))



class Issue552BoundaryTests(_ProbeTestBase):
    """#552：四個探針的判定邊界。每一案在 main（修正前）都會記成 pass 或 fail，修正後記 untested（或抓到漏洞）。"""

    META = "http://169.254.169.254/latest/meta-data/"

    def _ssrf_routes(self, handler, *dests: str) -> dict:
        routes: dict = {"/fetch?vibesec_unrelated=x": handler}
        for dest in (self.META, f"{AUTHORIZED_URL}/openapi.json", *dests):
            routes[f"/fetch?{urllib.parse.urlencode({'url': dest})}"] = handler
        return routes

    def test_ssrf_metadata_refused_but_canary_not_refused_is_untested(self):
        # 只用 denylist 擋 169.254：metadata 400，canary（內部位址）卻回 200 但沒有 openapi 標記（打到別的東西）
        def denylist_only(req: tg.TransportRequest):
            if "169.254" in urllib.parse.unquote(req.url):
                return (400, {"detail": "metadata blocked"})
            if "url=" in req.url:
                return (200, {"body": "<html>reverse proxy default page</html>"})
            return (422, {"detail": "missing url"})

        out, _ = self._probe(self._ssrf_routes(denylist_only))
        self.assertEqual(out.coverage["ssrf_metadata"], "untested")
        reason = out.control("ssrf_metadata")["reason"]
        self.assertIn("canary", reason)
        self.assertIn("ssrf_metadata.canary", reason)
        self.assertNotIn("vibesec.g5.ssrf-internal-fetch", {f.rule_id for f in out.findings})

        # canary 請求失敗（例如逾時）也一樣不能算拒絕
        def canary_times_out(req: tg.TransportRequest):
            if "169.254" in urllib.parse.unquote(req.url):
                return (403, {})
            if "url=" in req.url:
                return tg.TransportError(url=req.url, reason="逾時")
            return (422, {})

        timeout_out, _ = self._probe(self._ssrf_routes(canary_times_out))
        self.assertEqual(timeout_out.coverage["ssrf_metadata"], "untested")
        self.assertIn("請求失敗", timeout_out.control("ssrf_metadata")["reason"])

    def test_ssrf_declared_canary_is_used(self):
        canary = "http://10.0.0.5:8080/internal/health"
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {"ssrf_metadata": {
                "candidates": [{"path": "/fetch", "method": "GET", "param": "url"}],
                "canary": {"url": canary, "marker": "INTERNAL-OK"}}})

            def fetches_internal(req: tg.TransportRequest):
                dest = urllib.parse.parse_qs(urllib.parse.urlsplit(req.url).query).get("url", [""])[0]
                if dest == canary:
                    return (200, {"body": "INTERNAL-OK v1"})
                if dest:
                    return (400, {"detail": "blocked"})
                return (422, {})

            hit, tx = self._probe(self._ssrf_routes(fetches_internal, canary), policy_root=root)
            self.assertEqual(hit.coverage["ssrf_metadata"], "fail")
            self.assertIn("vibesec.g5.ssrf-internal-fetch", {f.rule_id for f in hit.findings})
            sent = [urllib.parse.parse_qs(urllib.parse.urlsplit(c.url).query).get("url", [""])[0]
                    for c in tx.calls if urllib.parse.urlsplit(c.url).path == "/fetch"]
            self.assertIn(canary, sent)
            # 宣告了 canary 就不再打預設的 127.0.0.1:<port>/openapi.json
            self.assertNotIn(f"{AUTHORIZED_URL}/openapi.json", sent)

            def refuses_all(req: tg.TransportRequest):
                return (400, {"detail": "blocked"}) if "url=" in req.url else (422, {})

            ok, _ = self._probe(self._ssrf_routes(refuses_all, canary), policy_root=root)
            self.assertEqual(ok.coverage["ssrf_metadata"], "pass")
            self.assertIn("canary", ok.control("ssrf_metadata")["reason"])

    def _jwt_paths_probe(self, routes: dict, paths: list[str]):
        legit = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"})
        with tree_copy("mode: shadow") as root:
            self._write_checks(root, {}, jwt_paths=paths)
            out, tx = self._probe(routes(legit), tokens=g5.ProbeTokens(token_a=legit), policy_root=root)
        return out, tx

    @staticmethod
    def _protected(legit: str, forged_status):
        def handle(req: tg.TransportRequest):
            auth = req.headers.get("Authorization") or ""
            if auth == f"Bearer {legit}":
                return (200, {"id": "u1"})
            return forged_status(auth) if callable(forged_status) else (forged_status, {})
        return handle

    def test_jwt_each_declared_path_is_judged(self):
        # /me 明確拒絕，/api/me 對偽造 token 回 500：以前只要一條 401 就記 pass
        out, _ = self._jwt_paths_probe(lambda legit: {"/me": self._protected(legit, 401),
                                                      "/api/me": self._protected(legit, 500)}, ["/me", "/api/me"])
        self.assertEqual(out.coverage["jwt_alg_none"], "untested")
        self.assertIn("/api/me", out.control("jwt_alg_none")["reason"])
        self.assertIn("500", out.control("jwt_alg_none")["reason"])

        # 偽造 token 回 302（導向登入頁）也不是明確拒絕
        redirect, _ = self._jwt_paths_probe(lambda legit: {"/me": self._protected(legit, 401),
                                                           "/api/me": self._protected(legit, 302)}, ["/me", "/api/me"])
        self.assertEqual(redirect.coverage["jwt_alg_none"], "untested")

        # 合法 token 在 /profile 拿不到 200：以前靜默跳過
        skipped, _ = self._jwt_paths_probe(lambda legit: {"/me": self._protected(legit, 401),
                                                          "/profile": (401, {})}, ["/me", "/profile"])
        self.assertEqual(skipped.coverage["jwt_alg_none"], "untested")
        self.assertIn("/profile", skipped.control("jwt_alg_none")["reason"])
        self.assertIn("合法 token", skipped.control("jwt_alg_none")["reason"])

        # 兩條都拒絕 → pass；任一條接受 → fail（即使另一條無法驗證）
        both, _ = self._jwt_paths_probe(lambda legit: {"/me": self._protected(legit, 401),
                                                       "/api/me": self._protected(legit, 403)}, ["/me", "/api/me"])
        self.assertEqual(both.coverage["jwt_alg_none"], "pass")
        self.assertIn("2 條", both.control("jwt_alg_none")["reason"])
        accepted, _ = self._jwt_paths_probe(lambda legit: {"/me": self._protected(legit, 500),
                                                           "/api/me": self._protected(legit, 200)}, ["/me", "/api/me"])
        self.assertEqual(accepted.coverage["jwt_alg_none"], "fail")
        self.assertIn("vibesec.g5.jwt-alg-none", {f.rule_id for f in accepted.findings})

    def test_jwt_alg_none_case_variants(self):
        def header_alg(auth: str) -> str:
            tok = auth.removeprefix("Bearer ")
            pad = tok.split(".")[0] + "=" * (-len(tok.split(".")[0]) % 4)
            return json.loads(base64.urlsafe_b64decode(pad))["alg"]

        for variant in ("None", "NONE"):
            with self.subTest(variant=variant):
                # 只擋小寫 none 的函式庫：大小寫變體被接受
                out, tx = self._jwt_paths_probe(lambda legit, v=variant: {"/me": self._protected(
                    legit, lambda auth: (200, {"id": "u1"}) if header_alg(auth) == v else (401, {}))}, ["/me"])
                self.assertEqual(out.coverage["jwt_alg_none"], "fail")
        _, tx = self._jwt_paths_probe(lambda legit: {"/me": self._protected(legit, 401)}, ["/me"])
        sent = {header_alg(c.headers.get("Authorization") or "") for c in tx.calls
                if (c.headers.get("Authorization") or "").endswith(".")}
        self.assertEqual(sent, {"none", "None", "NONE"})

    def test_swagger_5xx_is_untested(self):
        out, _ = self._probe({"/docs": (502, b"bad gateway"), "/openapi.json": (404, {})})
        self.assertEqual(out.coverage["swagger_exposed"], "untested")
        self.assertIn("HTTP 502", out.control("swagger_exposed")["reason"])
        self.assertNotIn("vibesec.g5.swagger-exposed", {f.rule_id for f in out.findings})
        # 200 仍優先於 5xx：有一條暴露就 fail
        fail_out, _ = self._probe({"/docs": (500, {}), "/openapi.json": (200, {"openapi": "3.1.0"})})
        self.assertEqual(fail_out.coverage["swagger_exposed"], "fail")

    def test_rate_limit_5xx_or_mixed_failures_are_untested(self):
        all_500, _ = self._probe({("POST", "/login"): (500, {})})
        self.assertEqual(all_500.coverage["rate_limit"], "untested")
        self.assertNotIn("vibesec.g5.missing-rate-limit", {f.rule_id for f in all_500.findings})

        counter = {"n": 0}

        def mixed(req: tg.TransportRequest):
            counter["n"] += 1
            return tg.TransportError(url=req.url, reason="逾時") if counter["n"] % 2 else (404, {})

        mixed_out, _ = self._probe({("POST", "/login"): mixed})
        self.assertEqual(mixed_out.coverage["rate_limit"], "untested")
        self.assertIn("請求失敗", mixed_out.control("rate_limit")["reason"])
        self.assertNotIn("vibesec.g5.missing-rate-limit", {f.rule_id for f in mixed_out.findings})

        # 401 之間夾一次 503：沒看到 429 也不能判缺速率限制
        counter["n"] = 0

        def one_503(_req: tg.TransportRequest):
            counter["n"] += 1
            return (503, {}) if counter["n"] == 7 else (401, {})

        flaky, _ = self._probe({("POST", "/login"): one_503})
        self.assertEqual(flaky.coverage["rate_limit"], "untested")
        # 有 429 就是證據，即使夾著 5xx
        counter["n"] = 0

        def throttled_after_500(_req: tg.TransportRequest):
            counter["n"] += 1
            return (500, {}) if counter["n"] == 1 else ((429, {}) if counter["n"] > 5 else (401, {}))

        thr, _ = self._probe({("POST", "/login"): throttled_after_500})
        self.assertEqual(thr.coverage["rate_limit"], "pass")


if __name__ == "__main__":
    unittest.main()
