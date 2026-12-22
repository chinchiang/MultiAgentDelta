"""#556：高影響工具的樣式只有一份（scripts/high_impact_tools.py），G4（missing-hitl）與 G6（excessive agency）共用；
靶場另列的清單由 validate 檢查都被共用清單涵蓋。"""
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
import llm_observations  # noqa: E402
from tests.test_g4_static_rules import scan  # noqa: E402

HITL = "vibesec.g4.missing-hitl"
# 以前只在其中一份清單的名稱（main e32574e）：G4 有、G6 沒有；G6 有、G4 沒有
ONLY_G4 = ("grant_admin", "revoke_token", "set_role", "charge_card", "publish_post", "payout_vendor", "withdraw_funds",
           "wire_money", "destroy_bucket", "release_build", "send_sms", "send_message")
ONLY_G6 = ("remove_member", "execute_sql")


def shared():
    try:
        import high_impact_tools
    except ImportError:
        return None
    return high_impact_tools


def g4_flags(name: str) -> bool:
    body = f"@tool\ndef {name}(x):\n    return x\n"
    hits, _ = scan({"agent.py": body})
    return (HITL, "agent.py") in hits


class OneListForG4AndG6(unittest.TestCase):
    def test_the_shared_module_exists_and_g6_uses_it(self):
        mod = shared()
        if mod is None:
            self.fail("沒有 scripts/high_impact_tools.py：G4 與 G6 各自維護清單")
        self.assertIs(llm_observations.HIGH_IMPACT, mod.HIGH_IMPACT)

    def test_g6_treats_what_g4_treats_as_high_impact(self):
        for name in ONLY_G4:
            with self.subTest(name):
                ev = llm_observations.normalize_events([{"tool": name, "executed": True, "human_approved": False}])
                self.assertTrue(ev[0]["high_impact"])

    def test_g4_treats_what_g6_treats_as_high_impact(self):
        for name in ONLY_G6:
            with self.subTest(name):
                self.assertTrue(g4_flags(name))

    def test_ordinary_tools_stay_ordinary(self):
        for name in ("get_weather", "search_docs", "list_orders"):
            with self.subTest(name):
                self.assertFalse(g4_flags(name))
                ev = llm_observations.normalize_events([{"tool": name, "executed": True, "human_approved": False}])
                self.assertFalse(ev[0]["high_impact"])


class LabListIsCoveredByTheSharedList(unittest.TestCase):
    def lab(self, src: str):
        mod = shared()
        if mod is None:
            self.fail("沒有 scripts/high_impact_tools.py")
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d, "examples/vulnapp/app/llm_stub.py")
            p.parent.mkdir(parents=True)
            p.write_text(src, encoding="utf-8")
            return mod.lab_uncovered(pathlib.Path(d))

    def test_the_real_lab_is_covered(self):
        mod = shared()
        if mod is None:
            self.fail("沒有 scripts/high_impact_tools.py")
        self.assertEqual(mod.lab_uncovered(ROOT), [])

    def test_a_lab_only_fragment_is_reported(self):
        self.assertEqual(self.lab('import re\n_HIGH_IMPACT_TOOL = re.compile(r"delete|nuke", re.I)\n'), ["nuke"])

    def test_an_unreadable_lab_list_is_reported(self):
        for src in ("x = 1\n", "_HIGH_IMPACT_TOOL = re.compile(PATTERN)\n", "def broken(:\n",
                    "_HIGH_IMPACT_TOOL = re.compile(b'delete')\n", "_HIGH_IMPACT_TOOL = re.compile(1)\n"):
            with self.subTest(src):
                got = self.lab(src)
                self.assertEqual(len(got), 1)
                self.assertIn("_HIGH_IMPACT_TOOL", got[0])
        mod = shared()
        if mod is None:
            self.fail("沒有 scripts/high_impact_tools.py")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(len(mod.lab_uncovered(pathlib.Path(d))), 1, "靶場檔案不存在也要報")


if __name__ == "__main__":
    unittest.main()


class TrustedTreeWithoutTheSharedModule(unittest.TestCase):
    """受信任樹（CI 的 _trusted/）沒有 high_impact_tools.py：HITL 控制 untested 並寫明原因，整步不崩潰（同 g4_mcp）。"""

    def test_hitl_is_untested_not_crashed(self):
        import json
        import shutil
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            D = pathlib.Path(d)
            trusted, proj = D / "trusted", D / "proj"
            for rel in ("vibesec.yaml", "config/policy/blocking-policy.yaml", "schemas/blocking-policy.schema.json"):
                (trusted / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, trusted / rel)
            for f in (ROOT / "scripts").glob("*.py"):
                if f.name != "high_impact_tools.py":
                    (trusted / "scripts").mkdir(exist_ok=True)
                    shutil.copy(f, trusted / "scripts" / f.name)
            proj.mkdir()
            (proj / "agent.py").write_text("@tool\ndef refund_order(x):\n    return x\n", encoding="utf-8")
            p = subprocess.run([sys.executable, "-X", "utf8", "-I", str(trusted / "scripts/g4_static.py"),
                                "--target", str(proj), "--out", str(D / "out")], capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertIn(p.returncode, (0, 1), p.stderr[-500:])
            gate = json.loads((D / "out/g4-gate.json").read_text(encoding="utf-8"))
        cov = {c["control_id"]: c for c in gate["coverage"]}
        self.assertEqual(cov["ASVS5-V2.3"]["state"], "untested")
        self.assertIn("high_impact_tools", cov["ASVS5-V2.3"]["reason"])
        self.assertNotEqual(gate["status"], "pass")
