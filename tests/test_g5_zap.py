"""G5 ZAP 彙整（scripts/g5_zap.py）共用來源解析與同源過濾測試。 / G5 ZAP origin filtering tests."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import g5_zap  # noqa: E402
from vibesec_policy import Policy  # noqa: E402


class G5ZapOriginTests(unittest.TestCase):
    ROOT = pathlib.Path(__file__).resolve().parents[1]
    AUTHORIZED_URL = "http://127.0.0.1:8000"
    CONF = {"40018": "FAIL"}
    IMPL: dict[str, str] = {}
    SQLI = {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3"}

    def _run_convert(self, tmp_dir: pathlib.Path, site_names: list[str], *, target_arg: str | None = AUTHORIZED_URL) -> dict:
        sites = [{"@name": name, "alerts": [self.SQLI]} for name in site_names]
        rep = tmp_dir / "zap-api.json"
        rep.write_text(json.dumps({"@version": "2.16.1", "site": sites}), encoding="utf-8")
        return g5_zap.convert({"api": rep, "baseline": None}, self.CONF, self.IMPL, Policy(self.ROOT), target=target_arg)

    def test_confused_or_malformed_origins_are_rejected_by_shared_parse_origin_and_same_origin(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            confused_urls = (
                "http://evil.example@127.0.0.1:8000",
                "http://user:pw@127.0.0.1:8000",
                "http://127.0.0.1:8000\\@evil.example",
                "http://127.0.0.1%3a8000",
                "http://ｅvil.example",
                "http://127.0.0.1:0",
            )
            for bad_site in confused_urls:
                with self.subTest(site=bad_site):
                    res = self._run_convert(tmp, [bad_site], target_arg=self.AUTHORIZED_URL)
                    self.assertEqual(res["coverage"]["zap_api_scan"]["state"], "untested")
                    self.assertEqual(res["results"], [])

            for rejected_url in (None, *confused_urls):
                with self.subTest(target_arg=rejected_url):
                    res = self._run_convert(tmp, [self.AUTHORIZED_URL], target_arg=rejected_url)
                    self.assertEqual(res["coverage"]["zap_api_scan"]["state"], "untested")
                    self.assertIn("沒有可解析的授權目標", res["coverage"]["zap_api_scan"]["reason"] or "")
                    self.assertEqual(res["results"], [])


class G5ZapAuthTests(unittest.TestCase):
    """#354：需認證目標在未認證狀態下零警示須記 untested，不得空洞 pass；有警示仍 fail。"""

    ROOT = pathlib.Path(__file__).resolve().parents[1]
    TARGET = "http://127.0.0.1:8000"
    CONF = {"40018": "FAIL"}
    IMPL: dict[str, str] = {}
    SQLI = {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3"}

    def _write(self, tmp: pathlib.Path, name: str, alerts: list[dict]) -> pathlib.Path:
        p = tmp / name
        p.write_text(json.dumps({"@version": "2.16.1", "site": [{"@name": self.TARGET, "alerts": alerts}]}), encoding="utf-8")
        return p

    def test_four_auth_and_alert_combinations(self):
        pol = Policy(self.ROOT)
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            clean = self._write(tmp, "clean.json", [])
            dirty = self._write(tmp, "dirty.json", [self.SQLI])
            # 1. 需認證目標＋已認證＋零警示 → pass
            r1 = g5_zap.convert({"api": clean, "baseline": clean}, self.CONF, self.IMPL, pol,
                                target=self.TARGET, authenticated=True, requires_auth=True)
            self.assertEqual([r1["coverage"][k]["state"] for k in ("zap_api_scan", "zap_baseline")], ["pass", "pass"])
            # 2. 需認證目標＋未認證＋零警示 → untested
            for auth_val in (False, None):
                with self.subTest(authenticated=auth_val):
                    r2 = g5_zap.convert({"api": clean, "baseline": clean}, self.CONF, self.IMPL, pol,
                                        target=self.TARGET, authenticated=auth_val, requires_auth=True)
                    for k in ("zap_api_scan", "zap_baseline"):
                        self.assertEqual(r2["coverage"][k]["state"], "untested")
                        self.assertEqual(r2["coverage"][k]["reason"], g5_zap.UNAUTH_REASON)
            # 3. 需認證目標＋未認證＋有警示 → fail（既有警示不得被壓掉）
            r3 = g5_zap.convert({"api": dirty, "baseline": dirty}, self.CONF, self.IMPL, pol,
                                target=self.TARGET, authenticated=False, requires_auth=True)
            self.assertEqual([r3["coverage"][k]["state"] for k in ("zap_api_scan", "zap_baseline")], ["fail", "fail"])
            self.assertEqual(len(r3["results"]), 1)
            # 4. 無需認證目標＋未認證＋零警示 → pass
            r4 = g5_zap.convert({"api": clean, "baseline": clean}, self.CONF, self.IMPL, pol,
                                target=self.TARGET, authenticated=False, requires_auth=False)
            self.assertEqual([r4["coverage"][k]["state"] for k in ("zap_api_scan", "zap_baseline")], ["pass", "pass"])

    def test_cli_authenticated_and_unauthenticated_flags_with_target_profile(self):
        """http://127.0.0.1:8000 在 config/target-profiles.yaml 宣告了 session_check／bola_idor／jwt_paths。"""
        import contextlib, io
        self.assertTrue(g5_zap.target_requires_auth(self.ROOT, self.TARGET))
        self.assertFalse(g5_zap.target_requires_auth(self.ROOT, "https://undeclared.example"))
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            clean = self._write(tmp, "clean.json", [])
            for flag, want in (("--unauthenticated", "untested"), ("--authenticated", "pass")):
                out = tmp / f"out-{flag.strip('-')}.json"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = g5_zap.main(["--report", f"api={clean}", "--report", f"baseline={clean}",
                                      "--conf", str(self.ROOT / "config/zap/api-scan.conf"),
                                      "--target", self.TARGET, flag, "--out", str(out)])
                self.assertEqual(rc, 0)
                doc = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual([doc["coverage"][k]["state"] for k in ("zap_api_scan", "zap_baseline")], [want, want])

    def test_zap_auth_wiring_invariant_passes_on_real_workflow_and_rejects_leaks(self):
        import yaml
        import ci_invariants as ci
        wf = yaml.safe_load((self.ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8"))
        self.assertEqual(ci.zap_auth_wiring(wf), [])
        # 突變：把 TOKEN_A 印出來 → 必須報錯
        bad = json.loads(json.dumps(wf))
        for st in bad["jobs"]["blackbox"]["steps"]:
            if str(st.get("name") or "").startswith("ZAP API Scan"):
                st["run"] += "\necho $TOKEN_A\n"
        errs = ci.zap_auth_wiring(bad)
        self.assertTrue(any("不得印出 TOKEN_A" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
