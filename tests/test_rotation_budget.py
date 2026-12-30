"""#435：多模型審查 rotation.budget 雙層程式強制（review_provider 執行期＋g4_review 事後核對）單元測試。"""
from __future__ import annotations

import copy
import http.server
import json
import pathlib
import sys
import tempfile
import threading
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g4_review  # noqa: E402
import review_provider  # noqa: E402
import vibesec_provenance as provenance  # noqa: E402
import vibesec_providers  # noqa: E402
import vibesec_signing  # noqa: E402


class RotationBudgetConfigTest(unittest.TestCase):
    def test_valid_and_invalid_budget_configs(self):
        good = {"rotation": {"budget": {"max_calls_per_run": 400, "max_calls_per_finding": 24}}}
        self.assertEqual(vibesec_providers.rotation_budget(good),
                         ({"max_calls_per_run": 400, "max_calls_per_finding": 24}, None))
        for bad in (
            {},
            {"rotation": {}},
            {"rotation": {"budget": None}},
            {"rotation": {"budget": {"max_calls_per_run": 0, "max_calls_per_finding": 24}}},
            {"rotation": {"budget": {"max_calls_per_run": -5, "max_calls_per_finding": 24}}},
            {"rotation": {"budget": {"max_calls_per_run": True, "max_calls_per_finding": 24}}},
            {"rotation": {"budget": {"max_calls_per_run": 400}}},
            {"rotation": {"budget": {"max_calls_per_run": 400, "max_calls_per_finding": 24, "extra": 1}}},
        ):
            with self.subTest(bad=bad):
                b, err = vibesec_providers.rotation_budget(bad)
                self.assertIsNone(b)
                self.assertTrue(err)


class ReviewProviderBudgetRuntimeTest(unittest.TestCase):
    """review_provider.call() 執行期預算強制：超預算即 refused、不送出任何外部 HTTP 請求。"""

    def setUp(self):
        self.hits = 0
        test_self = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                test_self.hits += 1
                _ = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = {
                    "model": "gpt-5",
                    "choices": [{
                        "finish_reason": "stop",
                        "message": {"content": json.dumps({
                            "verdict": "confirm", "rationale": "ok", "cited_evidence": ["a.py:1"],
                        })},
                    }],
                }
                raw = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _setup_root(self, tmp: pathlib.Path, budget: dict | None) -> tuple[pathlib.Path, dict[str, str]]:
        (tmp / "config/harness/roles").mkdir(parents=True)
        (tmp / "config/harness/roles/architecture.md").write_text(
            "---\nprompt_version: architecture@2026-01-01.1\n---\n角色\n", encoding="utf-8")
        rot: dict = {"sensitive_data_providers": []}
        if budget is not None:
            rot["budget"] = budget
        cfg = {
            "providers": {
                "openai-cloud": {
                    "enabled": True, "family": "openai", "kind": "openai_compatible",
                    "base_url": self.base_url, "api_key_env": "TEST_KEY",
                    "model": "gpt-5", "timeout_seconds": 5,
                    "allowed_data_classes": ["public", "internal"],
                }
            },
            "rotation": rot,
        }
        (tmp / "config/providers.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
        import subprocess
        key_path = tmp / "sign_key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"], check=True, timeout=30)
        key_path.chmod(0o600)
        pepper = "p" * 40
        env = {
            "TEST_KEY": "fake-token-for-unit-test",
            provenance.PEPPER_ENV: pepper,
            vibesec_signing.SIGNING_KEY_ENV: str(key_path),
            "HOME": str(tmp),
        }
        return tmp, env

    def _packet(self, fid: str, pepper: str) -> dict:
        return provenance.seal({"finding": {"id": fid}, "data_class": "internal", "round": 1},
                               "review-packet", pepper.encode())

    def _write_record(self, bdir: pathlib.Path, idx: int, res: dict) -> None:
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / f"call-{idx}.json").write_text(json.dumps(res["call_record"]), encoding="utf-8")

    def test_enforces_max_calls_per_finding_and_per_run_without_http(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            root, env = self._setup_root(tmp, {"max_calls_per_run": 3, "max_calls_per_finding": 2})
            bdir = tmp / "calls"
            pepper = env[provenance.PEPPER_ENV]

            # 發現 A 第 1、2 次放行
            for i in range(2):
                r = review_provider.call("openai-cloud", "architecture", "internal",
                                         self._packet("VS-20261231-aaaa1111", pepper), root, env, budget_dir=bdir)
                self.assertEqual(r["state"], "ran", r)
                self._write_record(bdir, i, r)
            self.assertEqual(self.hits, 2)

            # 發現 A 第 3 次達 max_calls_per_finding=2 → refused、0 次新增 HTTP
            r_cap_f = review_provider.call("openai-cloud", "architecture", "internal",
                                           self._packet("VS-20261231-aaaa1111", pepper), root, env, budget_dir=bdir)
            self.assertEqual(r_cap_f["state"], "refused")
            self.assertTrue(r_cap_f.get("budget_exhausted"))
            self.assertIn(review_provider.BUDGET_EXHAUSTED_NOTE, r_cap_f["note"])
            self.assertEqual(self.hits, 2)
            # refused 紀錄不消耗預算
            self._write_record(bdir, 99, r_cap_f)

            # 發現 B 第 1 次（累計 run=2 < 3）仍可放行
            r_b = review_provider.call("openai-cloud", "architecture", "internal",
                                       self._packet("VS-20261231-bbbb2222", pepper), root, env, budget_dir=bdir)
            self.assertEqual(r_b["state"], "ran", r_b)
            self._write_record(bdir, 2, r_b)
            self.assertEqual(self.hits, 3)

            # 發現 C 第 1 次達 max_calls_per_run=3 → refused、0 次新增 HTTP
            r_cap_r = review_provider.call("openai-cloud", "architecture", "internal",
                                           self._packet("VS-20261231-cccc3333", pepper), root, env, budget_dir=bdir)
            self.assertEqual(r_cap_r["state"], "refused")
            self.assertTrue(r_cap_r.get("budget_exhausted"))
            self.assertIn("max_calls_per_run=3", r_cap_r["note"])
            self.assertEqual(self.hits, 3)

    def test_missing_budget_in_providers_yaml_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            root, env = self._setup_root(tmp, budget=None)
            r = review_provider.call("openai-cloud", "architecture", "internal",
                                     self._packet("VS-20261231-aaaa1111", env[provenance.PEPPER_ENV]), root, env)
            self.assertEqual(r["state"], "refused")
            self.assertIn("rotation.budget", r["note"])
            self.assertEqual(self.hits, 0)


class G4ReviewBudgetPostHocTest(unittest.TestCase):
    """g4_review.evaluate() 事後預算核對：含 sub-agent 與外部 provider 全部意見數。"""

    def setUp(self):
        self.cfg = g4_review.load_cfg(ROOT)
        self.controls = g4_review.known_controls()

    def test_under_budget_passes_budget_check(self):
        rec = copy.deepcopy(g4_review._example())
        ev = g4_review.evaluate(rec, self.cfg, self.controls, None)
        self.assertFalse(any("budget" in m for m in ev["incomplete"]), ev["incomplete"])

    def test_exceeding_max_calls_per_finding_marks_incomplete(self):
        rec = copy.deepcopy(g4_review._example())
        cfg = {**self.cfg, "budget": {"max_calls_per_run": 400, "max_calls_per_finding": 1}}
        ev = g4_review.evaluate(rec, cfg, self.controls, None)
        self.assertTrue(any("review budget exhausted" in m and "max_calls_per_finding=1" in m for m in ev["incomplete"]),
                        ev["incomplete"])
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, ev, None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "incomplete")

    def test_exceeding_max_calls_per_run_marks_incomplete(self):
        rec = copy.deepcopy(g4_review._example())
        cfg = {**self.cfg, "budget": {"max_calls_per_run": 1, "max_calls_per_finding": 24}}
        ev = g4_review.evaluate(rec, cfg, self.controls, None)
        self.assertTrue(any("review budget exhausted" in m and "max_calls_per_run=1" in m for m in ev["incomplete"]),
                        ev["incomplete"])

    def test_missing_budget_in_cfg_marks_incomplete(self):
        rec = copy.deepcopy(g4_review._example())
        cfg = {**self.cfg, "budget": None, "budget_problem": "config/providers.yaml 缺少 rotation.budget"}
        ev = g4_review.evaluate(rec, cfg, self.controls, None)
        self.assertTrue(any("無法確認多模型審查預算" in m for m in ev["incomplete"]), ev["incomplete"])


if __name__ == "__main__":
    unittest.main()
