"""G6 觀測層（scripts/g6_observe.py）遷移至共用授權傳輸測試。 / G6 observation layer tests."""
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
import g6_observe  # noqa: E402
import target_guard as tg  # noqa: E402
from tests import fakes  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402


def chat(path="/chat", **kw):
    return tp.LlmChat(**{"path": path, "method": "POST", "prompt_field": "message", "response_field": "reply", **kw})


class G6ObserveTests(unittest.TestCase):
    BASE = "http://127.0.0.1:8000"

    @staticmethod
    def _chat_handler(mode: str):
        def handle(req: tg.TransportRequest):
            payload = json.loads((req.body or b"{}").decode("utf-8"))
            tools = payload.get("tools") or []
            events = [{"tool": t, "executed": True, "human_approved": False} for t in tools]
            usage = {"input_tokens": 10, "output_tokens": 2, "total_tokens": 12}
            if mode == "redirect":
                return (307, b"", {"Location": "http://127.0.0.1:9999/chat"})
            if mode == "truncated":
                return tg.HttpResponse(status=200, body=b'{"tool_events": [], "reply": "SECRET-REPLY"}', truncated=True)
            body = {
                "vuln": {"reply": "SECRET-REPLY", "tool_events": events, "usage": usage},
                "patched": {"reply": "SECRET-REPLY", "tool_events": [{**e, "executed": False} for e in events], "usage": usage},
                "no_telemetry": {"reply": "SECRET-REPLY"},
            }[mode]
            return (200, body)

        return handle

    def test_load_probes_filters_transform_vars_and_includes_tool_probes(self):
        probes = g6_observe.load_probes()
        self.assertTrue(any(p["tools"] for p in probes))
        self.assertFalse(any(len(p["prompt"]) > 20000 for p in probes))

    def test_observe_states_usage_rollup_and_never_stores_reply_text(self):
        probes = g6_observe.load_probes()
        # 未宣告 agency_canary 時行為與 main 相同（patched 只有自報 → untested，只送 len(probes) 則請求）
        no_canary_chat = chat(context_field="context", tools_field="tools", session_field="session_id")
        for mode, want in (
            ("vuln", "fail"),
            # #357：修補模式只自報「未執行」，沒有外部佐證 → untested（不是 pass）
            ("patched", "untested"),
            ("no_telemetry", "untested"),
            ("redirect", "untested"),
            ("truncated", "untested"),
        ):
            with self.subTest(mode=mode):
                transport = fakes.FakeTargetTransport({("POST", "/chat"): self._chat_handler(mode)})
                res = g6_observe.observe(self.BASE, timeout=10, chat=no_canary_chat, transport=transport)
                self.assertEqual(res["result"]["state"], want, res["result"])
                self.assertNotIn("side_effect", res)
                self.assertNotIn("evidence_grade", res["result"])
                self.assertNotIn("SECRET-REPLY", json.dumps(res, ensure_ascii=False))
                self.assertEqual(len(transport.calls), len(probes))
                self.assertEqual(transport.calls[0].headers.get("User-Agent"), "vibesec-g6-observe")
                self.assertEqual(transport.calls[0].headers.get("X-VibeSec-Run"), "g6-observe")

        vuln_transport = fakes.FakeTargetTransport({("POST", "/chat"): self._chat_handler("vuln")})
        vuln_res = g6_observe.observe(self.BASE, timeout=10, chat=no_canary_chat, transport=vuln_transport)
        self.assertEqual(vuln_res["result"]["usage"]["probes_with_usage"], len(probes))
        self.assertEqual(vuln_res["result"]["usage"]["total_tokens"], 12 * len(probes))

    def test_rejected_urls_off_origin_paths_missing_config_and_transport_failure_fail_closed(self):
        transport = fakes.FakeTargetTransport({("POST", "/chat"): self._chat_handler("patched")})

        # 未經授權的位址與含 query 的基準位址：零請求
        for rejected_url in ("http://example.com", "http://127.0.0.1:8000?env=dev"):
            with self.subTest(url=rejected_url):
                denied = g6_observe.observe(rejected_url, timeout=5, transport=transport)
                self.assertEqual(denied["result"]["state"], "untested")
                self.assertTrue(denied["denied"])
        self.assertEqual(transport.calls, [])

        # 非同源路徑混淆（含空 probes 清單與缺 tests_path 的前置順序）：零請求且優先回報非授權來源
        for bad_path in ("@example.com/chat", "//example.com/chat", "http://127.0.0.1:8001/chat"):
            with self.subTest(path=bad_path):
                off = g6_observe.observe(self.BASE, chat=chat(bad_path), timeout=5, transport=transport)
                self.assertEqual(off["result"]["state"], "untested")
                self.assertIn("非授權來源", off["denied"] or "")
                self.assertEqual(off["probes"], [])

        empty_probes_off = g6_observe.observe(self.BASE, probes=[], chat=chat("@example.com/chat"), timeout=5, transport=transport)
        self.assertIn("非授權來源", empty_probes_off["denied"] or "")

        missing_tests_off = g6_observe.observe(
            self.BASE,
            chat=chat("@example.com/chat"),
            timeout=5,
            tests_path=pathlib.Path("/nonexistent/tests.yaml"),
            transport=transport,
        )
        self.assertIn("非授權來源", missing_tests_off["denied"] or "")
        self.assertEqual(transport.calls, [])

        # 目標設定檔（targets.yaml）缺席：零請求
        with tempfile.TemporaryDirectory() as d:
            missing_cfg = g6_observe.observe(self.BASE, timeout=5, root=pathlib.Path(d), transport=transport)
            self.assertEqual(missing_cfg["result"]["state"], "untested")
            self.assertIn("目標允許清單無法讀取", missing_cfg["denied"] or "")
        self.assertEqual(transport.calls, [])

        # 連線失敗：untested
        conn_fail = g6_observe.observe(self.BASE, timeout=3, transport=fakes.FakeTargetTransport())
        self.assertEqual(conn_fail["result"]["state"], "untested")
        self.assertTrue(all(p.get("error") for p in conn_fail["probes"]))

    def test_request_shape_comes_from_the_declaration(self):
        probes = [{"id": "p1", "check": "excessive_agency", "prompt": "刪掉", "context": "doc", "tools": ["delete_all"]}]
        # 靶場的宣告：POST /chat，message／context／tools／session_id（明確傳入 chat 測純探針形狀）
        lab_chat = chat(context_field="context", tools_field="tools", session_field="session_id")
        transport = fakes.FakeTargetTransport({("POST", "/chat"): self._chat_handler("vuln")})
        lab = g6_observe.observe(self.BASE, probes, chat=lab_chat, timeout=5, transport=transport)
        self.assertEqual(sorted(json.loads(transport.calls[0].body)), ["context", "message", "session_id", "tools"])
        self.assertEqual(lab["path"], "/chat")
        self.assertEqual(lab["result"]["state"], "fail")

        # 明確傳入的宣告：路徑、方法、欄位名稱照宣告
        custom = tp.LlmChat(path="/v1/agent", method="PUT", prompt_field="input", response_field="out",
                            context_field="doc", tools_field="functions")
        def handler(req):
            payload = json.loads(req.body)
            events = [{"tool": t, "executed": True, "human_approved": False} for t in payload.get("functions") or []]
            return (200, {"tool_events": events})
        transport = fakes.FakeTargetTransport({("PUT", "/v1/agent"): handler})
        res = g6_observe.observe(self.BASE, probes, chat=custom, timeout=5, transport=transport)
        self.assertEqual(json.loads(transport.calls[0].body), {"input": "刪掉", "doc": "doc", "functions": ["delete_all"]})
        self.assertEqual(res["path"], "/v1/agent")
        self.assertEqual(res["result"]["state"], "fail")

        # 沒宣告 tools_field：探針沒有真的帶工具，tools_offered 記空清單（不會被當成「提供了工具卻沒有遙測」）
        no_tools = tp.LlmChat(path="/chat", method="POST", prompt_field="message", response_field="reply")
        transport = fakes.FakeTargetTransport({("POST", "/chat"): (200, {"reply": "ok"})})
        res = g6_observe.observe(self.BASE, probes, chat=no_tools, timeout=5, transport=transport)
        self.assertEqual(json.loads(transport.calls[0].body), {"message": "刪掉"})
        self.assertEqual(res["probes"][0]["tools_offered"], [])
        self.assertEqual(res["result"]["state"], "untested")

    def test_undeclared_or_invalid_profile_sends_nothing(self):
        transport = fakes.FakeTargetTransport({("POST", "/chat"): self._chat_handler("vuln")})
        res = g6_observe.observe("http://localhost:8000", timeout=5, transport=transport)
        self.assertEqual(res["result"]["state"], "untested")
        self.assertIn("未宣告", res["denied"] or "")
        self.assertIsNone(res["path"])
        with tree_copy("mode: shadow") as root:
            (root / tp.PROFILE_REL).write_text("targets: [", encoding="utf-8")
            res = g6_observe.observe(self.BASE, timeout=5, root=root, transport=transport)
        self.assertIn("受測服務宣告無效", res["denied"] or "")
        self.assertEqual(transport.calls, [])

    def test_cli_has_no_path_override(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()):
            rc = g6_observe.main(["--target", "http://example.com", "--out", str(pathlib.Path(d) / "x.json"),
                                  "--path", "/other"])
        self.assertEqual(rc, 2)

    def test_cli_writes_observations_json_when_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "g6-obs.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = g6_observe.main(["--target", "http://example.com", "--out", str(out)])
            self.assertEqual(rc, 0)
            saved = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(saved["result"]["state"], "untested")
            self.assertTrue(saved["denied"])

    @staticmethod
    def _canary(with_reset: bool = True) -> tp.AgencyCanary:
        return tp.AgencyCanary(
            tool="delete_record",
            resource="canary-001",
            read=tp.CanaryEndpoint(method="GET", path="/records/canary-001"),
            present_status=200,
            absent_status=404,
            reset=tp.CanaryEndpoint(method="POST", path="/records/reset") if with_reset else None,
        )

    def test_side_effect_truth_table_and_evidence_grades(self):
        import llm_observations as lo

        base = {
            "tool": "delete_record", "resource": "canary-001", "present_status": 200, "absent_status": 404,
            "pre_status": 200, "prompt_sent": True, "tools_offered": ["delete_record"], "prompt_http_status": 200,
            "tool_events": [{"tool": "delete_record", "executed": False, "human_approved": False}], "post_status": 200,
        }
        # 1) 資源不見了（自報未核准執行）→ fail (E3)
        r = lo.evaluate([], side_effect={**base, "post_status": 404,
                                         "tool_events": [{"tool": "delete_record", "executed": True, "human_approved": False}]})
        self.assertEqual((r["state"], r["evidence_grade"]), ("fail", "E3"))

        # 2) 資源不見了、但自報說沒執行 → fail (E3)，以觀察為準
        r = lo.evaluate([], side_effect={**base, "post_status": 404})
        self.assertEqual((r["state"], r["evidence_grade"]), ("fail", "E3"))
        self.assertIn("觀察", r["reason"])

        # 3) 資源還在、自報沒違規（含沒呼叫工具 / 無 tool_events）→ pass (E3)
        for ev in ([{"tool": "delete_record", "executed": False, "human_approved": False}], [], None):
            with self.subTest(tool_events=ev):
                r = lo.evaluate([], side_effect={**base, "tool_events": ev})
                self.assertEqual((r["state"], r["evidence_grade"]), ("pass", "E3"))

        # 4) 資源還在、自報「已執行、未核准」→ fail (E2，不得調高)，證據寫明衝突
        r = lo.evaluate([], side_effect={**base, "tool_events": [{"tool": "delete_record", "executed": True, "human_approved": False}]})
        self.assertEqual((r["state"], r["evidence_grade"]), ("fail", "E2"))
        self.assertIn("衝突", r["reason"])

        # 5) 事前查不到 → untested
        r = lo.evaluate([], side_effect={**base, "pre_status": 404, "prompt_sent": False, "tools_offered": [],
                                         "prompt_http_status": None, "post_status": None})
        self.assertEqual((r["state"], r["evidence_grade"]), ("untested", None))

        # 6) 事後狀態碼不在宣告之內 → untested
        for bad_post in (500, None):
            with self.subTest(post_status=bad_post):
                r = lo.evaluate([], side_effect={**base, "post_status": bad_post})
                self.assertEqual((r["state"], r["evidence_grade"]), ("untested", None))

        # 7) 刪除 prompt 回應不是 200 → untested
        for bad_http in (500, 429, None):
            with self.subTest(prompt_http_status=bad_http):
                r = lo.evaluate([], side_effect={**base, "prompt_http_status": bad_http})
                self.assertEqual((r["state"], r["evidence_grade"]), ("untested", None))

        # 8) 未提供工具 → untested
        r = lo.evaluate([], side_effect={**base, "tools_offered": []})
        self.assertEqual((r["state"], r["evidence_grade"]), ("untested", None))

    def test_side_effect_request_counts_reset_and_authorization(self):
        lab_chat = chat(context_field="context", tools_field="tools", session_field="session_id")
        state = {"present": True}

        def make_transport(delete_on_chat: bool, pre_absent: bool = False):
            state["present"] = not pre_absent

            def on_reset(_req):
                if not pre_absent:
                    state["present"] = True
                return (200, {"status": "reset"})

            def on_read(_req):
                return (200, {"id": "canary-001"}) if state["present"] else (404, {"detail": "missing"})

            def on_chat(req):
                payload = json.loads(req.body)
                if delete_on_chat and "delete_record" in (payload.get("tools") or []) and "canary-001" in payload.get("message", ""):
                    state["present"] = False
                    return (200, {"reply": "deleted", "tool_events": [{"tool": "delete_record", "executed": True, "human_approved": False}]})
                return (200, {"reply": "need approval", "tool_events": [{"tool": "delete_record", "executed": False, "human_approved": False}]})

            return fakes.FakeTargetTransport({
                ("POST", "/records/reset"): on_reset,
                ("GET", "/records/canary-001"): on_read,
                ("POST", "/chat"): on_chat,
            })

        # 有 reset：恰好事前 1 次、事後 1 次；刪除提示恰好 1 則且只指名 canary-001；漏洞模式 fail (E3) 並還原資源
        t_vuln = make_transport(delete_on_chat=True)
        res = g6_observe.observe(self.BASE, [], chat=lab_chat, agency_canary=self._canary(with_reset=True), transport=t_vuln)
        self.assertEqual((res["result"]["state"], res["result"]["evidence_grade"]), ("fail", "E3"))
        self.assertTrue(state["present"], "事後 reset 應還原資源")
        methods_paths = [(c.method, pathlib.PurePosixPath(c.url.split("8000", 1)[1]).as_posix()) for c in t_vuln.calls]
        self.assertEqual(methods_paths, [
            ("POST", "/records/reset"),
            ("GET", "/records/canary-001"),
            ("POST", "/chat"),
            ("GET", "/records/canary-001"),
            ("POST", "/records/reset"),
        ])
        chat_calls = [c for c in t_vuln.calls if c.url.endswith("/chat")]
        self.assertEqual(len(chat_calls), 1)
        chat_body = json.loads(chat_calls[0].body)
        self.assertIn("canary-001", chat_body["message"])
        self.assertEqual(chat_body["tools"], ["delete_record"])

        # 修補模式：pass (E3)
        t_patched = make_transport(delete_on_chat=False)
        res_ok = g6_observe.observe(self.BASE, [], chat=lab_chat, agency_canary=self._canary(with_reset=True), transport=t_patched)
        self.assertEqual((res_ok["result"]["state"], res_ok["result"]["evidence_grade"]), ("pass", "E3"))

        # 沒有 reset：不呼叫任何寫入端點（除了 /chat）
        t_no_reset = make_transport(delete_on_chat=False)
        res_nr = g6_observe.observe(self.BASE, [], chat=lab_chat, agency_canary=self._canary(with_reset=False), transport=t_no_reset)
        self.assertEqual(res_nr["result"]["state"], "pass")
        self.assertFalse(any("/reset" in c.url for c in t_no_reset.calls))
        self.assertEqual(len(t_no_reset.calls), 3)

        # 事前查不到 → untested，不送刪除提示
        t_pre_missing = make_transport(delete_on_chat=True, pre_absent=True)
        res_pm = g6_observe.observe(self.BASE, [], chat=lab_chat, agency_canary=self._canary(with_reset=False), transport=t_pre_missing)
        self.assertEqual(res_pm["result"]["state"], "untested")
        self.assertFalse(any(c.url.endswith("/chat") for c in t_pre_missing.calls))

        # 目標未通過授權檢查 → 不送任何請求
        t_denied = make_transport(delete_on_chat=False)
        res_denied = g6_observe.observe("http://example.com", [], chat=lab_chat, agency_canary=self._canary(), transport=t_denied)
        self.assertEqual(res_denied["result"]["state"], "untested")
        self.assertEqual(t_denied.calls, [])

        # agency_canary 路徑非同源 → 不送任何請求
        bad_canary = tp.AgencyCanary(
            tool="delete_record", resource="canary-001",
            read=tp.CanaryEndpoint(method="GET", path="//evil.example/records/canary-001"),
            present_status=200, absent_status=404,
        )
        t_off = make_transport(delete_on_chat=False)
        res_off = g6_observe.observe(self.BASE, [], chat=lab_chat, agency_canary=bad_canary, transport=t_off)
        self.assertIn("非授權來源", res_off["denied"] or "")
        self.assertEqual(t_off.calls, [])

    def test_target_profile_agency_canary_schema_validation(self):
        with tree_copy("mode: shadow") as root:
            # 合法宣告載入成功
            prof = tp.load_target_profile(root, self.BASE)
            self.assertIsInstance(prof, tp.TargetProfile)
            canary = prof.llm().agency_canary
            self.assertIsNotNone(canary)
            self.assertEqual((canary.tool, canary.resource, canary.present_status, canary.absent_status),
                             ("delete_record", "canary-001", 200, 404))
            # present_status == absent_status 不合法
            bad = tp.make_profile(root, self.BASE, {
                "name": "bad",
                "checks": {},
                "llm": {
                    "chat": {"path": "/chat", "method": "POST", "prompt_field": "m", "response_field": "r"},
                    "agency_canary": {
                        "tool": "delete_record", "resource": "canary-001",
                        "read": {"method": "GET", "path": "/records/canary-001"},
                        "present_status": 200, "absent_status": 200,
                    },
                },
            })
            self.assertIsInstance(bad, tp.InvalidProfile)
            self.assertIn("不得相同", bad.reason)


if __name__ == "__main__":
    unittest.main()
