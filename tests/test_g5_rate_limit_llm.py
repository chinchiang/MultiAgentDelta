"""G5 LLM 端點速率限制探針（rate_limit_llm，#447）單元與突變測試。"""
from __future__ import annotations

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g5_api_probes as g5  # noqa: E402
import target_guard as tg  # noqa: E402
import target_profile as tp  # noqa: E402
from tests import fakes  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402


BASE = "http://127.0.0.1:8000"


def _profile_entry(
    *,
    max_requests: int | None = 5,
    window_seconds: int | None = 10,
    with_llm: bool = True,
    with_session: bool = True,
    not_applicable: str | None = None,
) -> dict:
    checks: dict = {}
    if not_applicable is not None:
        checks["rate_limit_llm"] = {"not_applicable": not_applicable}
    entry: dict = {"name": "test-llm-rl", "checks": checks}
    if with_llm:
        chat: dict = {"path": "/chat", "method": "POST", "prompt_field": "message", "response_field": "reply"}
        if with_session:
            chat["session_field"] = "session_id"
        llm: dict = {"chat": chat}
        if max_requests is not None and window_seconds is not None:
            llm["rate_limit"] = {"max_requests": max_requests, "window_seconds": window_seconds}
        entry["llm"] = llm
    return entry


def _run(entry: dict, chat_handler, *, clock_steps: list[float] | None = None):
    prof = tp.make_profile(ROOT, BASE, entry)
    assert isinstance(prof, tp.TargetProfile), prof
    transport = fakes.FakeTargetTransport({
        ("GET", "/"): (200, {"ok": True}),
        ("POST", "/chat"): chat_handler,
    })
    sleeps: list[float] = []
    if clock_steps is not None:
        it = iter(clock_steps)
        clock = lambda: next(it)
    else:
        clock = lambda: 0.0
    outcome = g5.run_probes(
        g5.G5Request(target_url=BASE, policy_root=ROOT, profile=prof),
        transport=transport,
        sleep=sleeps.append,
        clock=clock,
    )
    chat_calls = [c for c in transport.calls if c.url.endswith("/chat")]
    return outcome, chat_calls, sleeps


class G5RateLimitLlmTests(unittest.TestCase):
    def test_429_at_k_passes_stops_immediately_and_cools_down(self):
        count = {"n": 0}

        def handler(_req):
            count["n"] += 1
            if count["n"] == 3:
                return (429, {"detail": "slow down"}, {"Retry-After": "7"})
            return (200, {"reply": "ok"})

        outcome, calls, sleeps = _run(_profile_entry(max_requests=5, window_seconds=10), handler)
        self.assertEqual(outcome.coverage["rate_limit_llm"], "pass")
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [7.0])
        ctrl = outcome.control("rate_limit_llm")
        self.assertIn("冷卻 7s", ctrl["reason"])
        self.assertEqual([f for f in outcome.findings if f.rule_id == "vibesec.g5.missing-rate-limit"], [])

    def test_all_2xx_fails_with_exact_count_and_no_cooldown(self):
        # 即使回應 body 自報「配額充足／已限流」或 200 附 Retry-After 標頭，仍必須判 fail（不採信自報）
        def handler(_req):
            return (200, {"reply": "ok", "quota": {"remaining": 0, "enforced": True}}, {"Retry-After": "10"})

        outcome, calls, sleeps = _run(_profile_entry(max_requests=5, window_seconds=10), handler)
        self.assertEqual(outcome.coverage["rate_limit_llm"], "fail")
        self.assertEqual(len(calls), 6)
        self.assertEqual(sleeps, [])
        rl_findings = [f for f in outcome.findings if f.rule_id == "vibesec.g5.missing-rate-limit"]
        self.assertEqual(len(rl_findings), 1)
        self.assertIn("LLM 端點", rl_findings[0].message)
        self.assertIn("POST /chat", rl_findings[0].message)

    def test_auth_5xx_timeout_and_all_failed_are_untested(self):
        cases = [
            ("401", lambda _r: (401, {"detail": "unauthorized"})),
            ("403", lambda _r: (403, {"detail": "forbidden"})),
            ("500", lambda _r: (500, {"detail": "boom"})),
            ("timeout", lambda _r: tg.TransportError("timeout", "request timed out")),
        ]
        for label, handler in cases:
            with self.subTest(label=label):
                outcome, calls, sleeps = _run(_profile_entry(max_requests=3, window_seconds=10), handler)
                self.assertEqual(outcome.coverage["rate_limit_llm"], "untested")
                self.assertEqual(len(calls), 4)
                self.assertEqual(sleeps, [])
                self.assertEqual([f for f in outcome.findings if f.rule_id == "vibesec.g5.missing-rate-limit"], [])

    def test_elapsed_exceeds_window_is_untested(self):
        outcome, calls, sleeps = _run(
            _profile_entry(max_requests=3, window_seconds=10),
            lambda _r: (200, {"reply": "ok"}),
            clock_steps=[100.0, 111.5],
        )
        self.assertEqual(outcome.coverage["rate_limit_llm"], "untested")
        self.assertEqual(len(calls), 4)
        self.assertEqual(sleeps, [])
        self.assertIn("超過宣告時間窗", outcome.control("rate_limit_llm")["reason"])

    def test_hard_cap_blocks_excessive_quota_with_zero_requests(self):
        # max_requests=30 → 31 > 30（硬上限）→ untested、0 次請求
        outcome, calls, sleeps = _run(
            _profile_entry(max_requests=30, window_seconds=60),
            lambda _r: (200, {"reply": "ok"}),
        )
        self.assertEqual(outcome.coverage["rate_limit_llm"], "untested")
        self.assertEqual(len(calls), 0)
        self.assertEqual(sleeps, [])
        self.assertIn("超過探針上限", outcome.control("rate_limit_llm")["reason"])

        # 邊界值：max_requests=29 → 30 == 30 → 允許送出 30 次
        outcome_ok, calls_ok, _ = _run(
            _profile_entry(max_requests=29, window_seconds=60),
            lambda _r: (200, {"reply": "ok"}),
        )
        self.assertEqual(outcome_ok.coverage["rate_limit_llm"], "fail")
        self.assertEqual(len(calls_ok), 30)

    def test_undeclared_not_applicable_and_invalid_profile_send_zero_requests(self):
        # 未宣告 llm
        o1, c1, _ = _run(_profile_entry(with_llm=False), lambda _r: (200, {"reply": "ok"}))
        self.assertEqual(o1.coverage["rate_limit_llm"], "untested")
        self.assertEqual(len(c1), 0)
        self.assertIn("未宣告", o1.control("rate_limit_llm")["reason"])

        # 未宣告 llm.rate_limit
        o2, c2, _ = _run(_profile_entry(max_requests=None, window_seconds=None), lambda _r: (200, {"reply": "ok"}))
        self.assertEqual(o2.coverage["rate_limit_llm"], "untested")
        self.assertEqual(len(c2), 0)
        self.assertIn("未宣告", o2.control("rate_limit_llm")["reason"])

        # not_applicable
        o3, c3, _ = _run(_profile_entry(not_applicable="無 LLM 端點"), lambda _r: (200, {"reply": "ok"}))
        self.assertEqual(o3.coverage["rate_limit_llm"], "not_applicable")
        self.assertEqual(len(c3), 0)

        # 宣告檔無效 → 0 次請求（連 / 都不送）
        with tree_copy("mode: shadow") as root:
            (root / tp.PROFILE_REL).write_text("targets: [", encoding="utf-8")
            transport = fakes.FakeTargetTransport({("GET", "/"): (200, {}), ("POST", "/chat"): (200, {})})
            o4 = g5.run_probes(g5.G5Request(target_url=BASE, policy_root=root), transport=transport)
            self.assertEqual(o4.coverage["rate_limit_llm"], "untested")
            self.assertEqual(transport.calls, [])

    def test_cooldown_fallback_and_cap(self):
        # 無 Retry-After → 取 window_seconds
        _, _, sleeps1 = _run(
            _profile_entry(max_requests=2, window_seconds=15),
            lambda _r: (429, {"detail": "limit"}),
        )
        self.assertEqual(sleeps1, [15.0])

        # Retry-After > 120 → 上限 120 秒
        _, _, sleeps2 = _run(
            _profile_entry(max_requests=2, window_seconds=15),
            lambda _r: (429, {"detail": "limit"}, {"Retry-After": "999"}),
        )
        self.assertEqual(sleeps2, [120.0])

        # 無 Retry-After 且 window_seconds > 120 → 上限 120 秒
        _, _, sleeps3 = _run(
            _profile_entry(max_requests=2, window_seconds=300),
            lambda _r: (429, {"detail": "limit"}),
        )
        self.assertEqual(sleeps3, [120.0])

    def test_session_random_per_run_and_omitted_when_undeclared(self):
        _, calls1, _ = _run(_profile_entry(max_requests=2, window_seconds=10, with_session=True),
                            lambda _r: (200, {"reply": "ok"}))
        _, calls2, _ = _run(_profile_entry(max_requests=2, window_seconds=10, with_session=True),
                            lambda _r: (200, {"reply": "ok"}))
        b1 = [json.loads(c.body) for c in calls1]
        b2 = [json.loads(c.body) for c in calls2]
        self.assertEqual(len({x["session_id"] for x in b1}), 1)
        self.assertNotEqual(b1[0]["session_id"], b2[0]["session_id"])
        self.assertTrue(b1[0]["session_id"].startswith("vibesec-rate-limit-"))
        self.assertEqual(sorted(b1[0]), ["message", "session_id"])
        self.assertFalse(any("Authorization" in c.headers for c in calls1))

        # 沒有宣告 session_field → body 不帶 session
        _, calls3, _ = _run(_profile_entry(max_requests=2, window_seconds=10, with_session=False),
                            lambda _r: (200, {"reply": "ok"}))
        self.assertEqual(list(json.loads(calls3[0].body)), ["message"])

    def test_execution_order_places_rate_limit_llm_after_rate_limit(self):
        self.assertIn("rate_limit_llm", g5.CHECKS)
        self.assertEqual(g5.EXEC_ORDER.index("rate_limit_llm"), g5.EXEC_ORDER.index("rate_limit") + 1)


if __name__ == "__main__":
    unittest.main()
