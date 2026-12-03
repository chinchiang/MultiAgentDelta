"""評測輸出的可重現性（#476）：整合層情境在隨機埠啟動的本機服務，origin 不得寫進案例列。
run_evals 在截斷之前，把情境自己啟動的位址精確換成固定的佔位字串；判定（status_reason_contains）仍用原文。"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_evals  # noqa: E402

CASES = ("g5-jwksorigin-incomplete-01", "g5-ssrf-incomplete-01")


def load_case(cid: str) -> dict:
    return yaml.safe_load((ROOT / f"evals/cases/g5/{cid}.yaml").read_text(encoding="utf-8"))


class FakeIntegration(run_evals.IntegrationRunner):
    """回傳固定 gate 的整合層：origins 是「這個情境自己啟動的服務」（url → 角色），模擬 _local 的登記。"""
    name = "fake-integration"

    def __init__(self, gate: dict, started: dict[str, str], err: str | None = None):
        super().__init__()
        self.gate, self.started, self.err = gate, started, err   # started：url → 角色

    def handles(self, case):
        return None

    def _scenario(self, case):
        for url, role in self.started.items():
            self._local(url, role)
        return set(), self.err, self.gate


def status_case(**expected) -> dict:
    return {"id": "c", "gate": "G5", "domain": "d", "held_out": False, "input": {"kind": "http"},
            "expected": {"gate_status": "incomplete", **expected}}


class RealScenariosTest(unittest.TestCase):
    """端到端：真的整合層情境（本機 stub 在隨機埠）。"""

    def rows(self):
        cases = [load_case(c) for c in CASES]
        return run_evals.evaluate(cases, [run_evals.IntegrationRunner()])

    def test_two_runs_give_identical_rows(self):
        a, b = self.rows(), self.rows()
        self.assertEqual([r["outcome"] for r in a], ["STATUS_OK", "STATUS_OK"])
        self.assertEqual(a, b)

    def test_reason_has_placeholder_not_local_origin(self):
        for r in self.rows():
            with self.subTest(case=r["id"]):
                self.assertNotIn("127.0.0.1:", r["reason"] or "")
                self.assertIn(run_evals.LOCAL_PLACEHOLDERS["stub"], r["reason"] or "")


class RedactionTest(unittest.TestCase):
    """evaluate + 假的整合層：替換的時機與範圍。"""

    def evaluate(self, case, runner):
        try:
            return run_evals.evaluate([case], [runner])
        except Exception as e:   # 紅燈要是 FAIL
            self.fail(f"evaluate 不應該拋出例外：{type(e).__name__}：{e}")

    def reason(self, gate, origins, case=None, err=None):
        rows = self.evaluate(case or status_case(), FakeIntegration(gate, origins, err))
        return rows[0]["outcome"], rows[0]["reason"]

    def test_replaced_before_truncation(self):
        """origin 長度不同（埠號位數不同）時，截斷後的 reason 仍然相同：替換在截斷之前。"""
        tail = "x" * 200
        got = set()
        for port in ("5", "65000"):
            url = f"http://127.0.0.1:{port}"
            gate = {"status": "incomplete", "status_reason": f"未宣告：{url} 的受測服務宣告沒有列 a；{tail}", "coverage": []}
            got.add(self.reason(gate, {url: "stub"}))
        self.assertEqual(len(got), 1, got)

    def test_host_port_without_scheme_is_replaced(self):
        gate = {"status": "incomplete", "status_reason": "paths 鍵 @127.0.0.1:41234/y 不是授權來源", "coverage": []}
        _, reason = self.reason(gate, {"http://127.0.0.1:41234": "canary"})
        self.assertNotIn("127.0.0.1:41234", reason)
        self.assertIn(run_evals.LOCAL_PLACEHOLDERS["canary"], reason)

    def test_unregistered_addresses_are_kept(self):
        """不是情境自己啟動的位址原樣保留；同前綴的較長埠號也不被替換。"""
        gate = {"status": "incomplete",
                "status_reason": "a http://127.0.0.1:4100 b http://127.0.0.1:41001 c http://10.0.0.5:4100", "coverage": []}
        _, reason = self.reason(gate, {"http://127.0.0.1:4100": "stub"})
        self.assertIn("http://127.0.0.1:41001", reason)
        self.assertIn("http://10.0.0.5:4100", reason)
        self.assertNotIn("http://127.0.0.1:4100 ", reason)

    def test_status_reason_contains_uses_original_text(self):
        url = "http://127.0.0.1:43210"
        gate = {"status": "incomplete", "status_reason": f"未宣告：{url} 的受測服務宣告沒有列 a", "coverage": []}
        outcome, reason = self.reason(gate, {url: "stub"}, case=status_case(status_reason_contains=url))
        self.assertEqual(outcome, "STATUS_OK")
        self.assertNotIn(url, reason)

    def test_error_text_is_replaced(self):
        url = "http://127.0.0.1:43211"
        outcome, reason = self.reason(None, {url: "proxy"}, err=f"連不上 {url}")
        self.assertEqual(outcome, "incomplete")
        self.assertEqual(reason, f"連不上 {run_evals.LOCAL_PLACEHOLDERS['proxy']}")

    def test_exception_text_is_replaced_before_truncation(self):
        class Raising(FakeIntegration):
            def _scenario(self, case):
                self._local("http://127.0.0.1:43212", "stub")
                # 位址跨過截斷點（例外訊息截到 120 個字元）：先截斷再替換，會留下半截的 http://127.0.0.1:43…
                raise OSError("x" * 110 + "http://127.0.0.1:43212" + "y" * 200)
        rows = self.evaluate(status_case(), Raising({}, {}))
        self.assertNotIn("127.0.0.1", rows[0]["reason"])
        self.assertIn(run_evals.LOCAL_PLACEHOLDERS["stub"], rows[0]["reason"])

    def test_address_inside_a_longer_address_is_kept(self):
        """前面接數字或點的不是同一個位址（10.127.0.0.1:4100 不是 127.0.0.1:4100）。"""
        gate = {"status": "incomplete", "status_reason": "a 10.127.0.0.1:4100 b", "coverage": []}
        _, reason = self.reason(gate, {"http://127.0.0.1:4100": "stub"})
        self.assertIn("10.127.0.0.1:4100", reason)

    def test_origins_do_not_leak_between_runs(self):
        """登記只對當次 run 有效：上一個情境的位址不能影響下一個情境。"""
        runner = FakeIntegration({"status": "incomplete", "status_reason": "http://127.0.0.1:43213", "coverage": []},
                                 {"http://127.0.0.1:43213": "stub"})
        self.evaluate(status_case(), runner)
        runner.started = {}
        rows = self.evaluate(status_case(), runner)
        self.assertIn("http://127.0.0.1:43213", rows[0]["reason"])


class G1ErrorTextTest(unittest.TestCase):
    """G1 的錯誤訊息取 stderr 的最後 120 個字元：替換要在截斷之前（#476 code review）。"""

    def test_proxy_address_straddling_the_cut_is_replaced(self):
        from unittest import mock

        def fake_run(args, **kw):   # slopcheck 沒寫出閘門結果，stderr 帶 proxy 位址、而且剛好跨過最後 120 個字元的邊界
            proxy = kw["env"]["HTTPS_PROXY"]
            # 最後 120 個字元從 proxy 的第 12 個字元起算（切掉「https://127.」）：先截斷再替換，會留下「0.0.1:<埠號>」
            return subprocess.CompletedProcess(args, 2, "", "e" * 50 + proxy + "z" * (120 - len(proxy) + 12))

        case = {"id": "g1t", "gate": "G1", "domain": "d", "held_out": False,
                "input": {"kind": "manifest", "integration": "g1-registry-timeout", "ecosystem": "npm", "added": ["x"]},
                "expected": {"gate_status": "incomplete"}}
        with mock.patch.object(run_evals.subprocess, "run", side_effect=fake_run):
            rows = run_evals.evaluate([case], [run_evals.IntegrationRunner()])
        self.assertEqual(rows[0]["outcome"], "incomplete")
        self.assertNotIn("0.0.1:", rows[0]["reason"])
        self.assertIn(run_evals.LOCAL_PLACEHOLDERS["proxy"], rows[0]["reason"])
        self.assertNotIn("eeeee", rows[0]["reason"])   # 取的是 stderr 的最後一段（錯誤通常在最後），不是開頭


if __name__ == "__main__":
    unittest.main()
