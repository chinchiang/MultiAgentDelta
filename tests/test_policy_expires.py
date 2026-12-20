"""政策例外的 expires 寫成日期時間（#497）：閘門照常產出結果，該筆例外不套用、寫明原因，不崩潰。

不加引號的 `expires: 2099-01-10 00:00:00` 經 YAML 解析成 datetime；以前通過 isinstance(exp, date) 後在 exp < today
拋 TypeError，G0–G3 與 build_reports 全部 traceback（本機 exit 1 會被讀成 blocking）。
"""
import json
import pathlib
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g0_threat_model  # noqa: E402
import g0_trifecta  # noqa: E402
from vibesec_policy import load_policy, temp_policy_root  # noqa: E402


def _policy_with_raw_expires(root: pathlib.Path, expires_text: str, agent_id: str = "c-claude") -> None:
    """把 G0 致命三要素的例外寫進暫存政策，expires 以原文（不加引號）寫入，讓 YAML 自己解析成 datetime。"""
    pf = root / "config/policy/blocking-policy.yaml"
    pol = yaml.safe_load(pf.read_text(encoding="utf-8"))
    pol["exceptions"] = []
    text = yaml.safe_dump(pol, allow_unicode=True, sort_keys=False)
    text += ("exceptions:\n"
             f"  - rule_id: {g0_trifecta.RULE}\n"
             "    path_glob: docs/threat-model.yaml\n"
             f"    agent_id: {agent_id}\n"
             "    reason: selftest\n"
             "    approved_by: o\n"
             f"    expires: {expires_text}\n")
    text = text.replace("exceptions: []\n", "", 1)
    pf.write_text(text, encoding="utf-8")


class DatetimeExpiresDoesNotCrashGates(unittest.TestCase):
    def test_policy_loads_and_ignores_datetime_expires(self):
        for text in ("2099-01-10 00:00:00", "2099-01-10T00:00:00"):
            with self.subTest(expires=text), temp_policy_root() as pr:
                _policy_with_raw_expires(pr, text)
                raw = yaml.safe_load((pr / "config/policy/blocking-policy.yaml").read_text(encoding="utf-8"))
                self.assertEqual(type(raw["exceptions"][0]["expires"]).__name__, "datetime")   # 前提
                policy, problem = load_policy(pr, project_root=ROOT)
                self.assertIsNone(problem)
                project = policy.for_project(ROOT, scope="full")
                self.assertTrue(any("expires 格式無效" in x and "須為 YYYY-MM-DD" in x for x in project.ignored),
                                project.ignored)

    def test_g0_gate_still_produces_result(self):
        for text in ("2099-01-10 00:00:00", "2099-01-10T00:00:00"):
            with self.subTest(expires=text), temp_policy_root() as pr, tempfile.TemporaryDirectory() as d:
                _policy_with_raw_expires(pr, text)
                (pr / "docs").mkdir(exist_ok=True)
                (pr / "docs/threat-model.yaml").write_bytes((ROOT / "docs/threat-model.yaml").read_bytes())
                g = g0_threat_model.check(ROOT, pathlib.Path(d), policy_root=pr, project_root=ROOT)
                self.assertIn(g["status"], ("pass", "fail"))   # 照常判定，不是 traceback、也不是政策讀不到
                why = g["status_reason"] or ""
                self.assertIn("expires 格式無效", why)
                self.assertIn("須為 YYYY-MM-DD", why)
                findings = json.loads((pathlib.Path(d) / "g0-findings.json").read_text(encoding="utf-8"))["findings"]
                # 例外不套用：c-claude 的致命三要素發現沒有 exception（照政策 tier）
                tri = [f for f in findings if f["rule_id"] == g0_trifecta.RULE]
                self.assertTrue(tri)
                self.assertFalse(any(f.get("exception") for f in tri))

    def test_plain_date_still_applies(self):
        with temp_policy_root() as pr, tempfile.TemporaryDirectory() as d:
            _policy_with_raw_expires(pr, "2099-01-10")
            (pr / "docs").mkdir(exist_ok=True)
            (pr / "docs/threat-model.yaml").write_bytes((ROOT / "docs/threat-model.yaml").read_bytes())
            g0_threat_model.check(ROOT, pathlib.Path(d), policy_root=pr, project_root=ROOT)
            findings = json.loads((pathlib.Path(d) / "g0-findings.json").read_text(encoding="utf-8"))["findings"]
            tri = [f for f in findings if f["rule_id"] == g0_trifecta.RULE]
            self.assertTrue(tri and all(f.get("exception", {}).get("expires") == "2099-01-10" for f in tri))


if __name__ == "__main__":
    unittest.main()
