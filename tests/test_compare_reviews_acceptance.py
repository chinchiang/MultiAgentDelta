"""docs/12 §四 評測驗收門檻程式判定測試（#371）。"""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import compare_reviews  # noqa: E402

AGENTS = {
    "A": [("A1", "model-a", "fa")],
    "B": [("B1", "model-a", "fa"), ("B2", "model-a2", "fa")],
    "C": [("C1", "model-a", "fa"), ("C2", "model-b", "fb")],
}


def build_run(root: pathlib.Path, n_pos: int, n_neg: int, a_pos_catch: int, c_pos_catch: int,
              c_fp: int = 0, a_fp: int = 0, high_risk_count: int | None = None,
              include_rule_meta: bool = True):
    """建立合成三組比較資料：A 抓前 a_pos_catch 個正例，C 抓前 c_pos_catch 個正例。"""
    pos = [f"pos-{i:03d}" for i in range(n_pos)]
    neg = [f"neg-{i:03d}" for i in range(n_neg)]
    hr_n = n_pos if high_risk_count is None else high_risk_count
    plan = {
        "data_class": "internal",
        "arms": {
            arm: {
                "label": arm,
                "families": sorted({f for _, _, f in ags}),
                "agents": [{"agent": a, "provider": p, "role": "appsec", "family": f} for a, p, f in ags],
            }
            for arm, ags in AGENTS.items()
        },
        "calls": [
            {"arm": arm, "packet_id": pid, "agent": a, "provider": p, "family": f, "role": "appsec",
             "data_class": "internal", "out": f"out/{arm}/{pid}/{a}.json"}
            for arm, ags in AGENTS.items() for pid in pos + neg for a, p, f in ags
        ],
    }
    cases = {}
    for idx, pid in enumerate(pos):
        meta = {"case_id": f"case-{pid}", "should_flag": True, "packet_sha256": None}
        if include_rule_meta:
            if idx < hr_n:
                meta.update(rule_id="vibesec.g4.missing-owner-filter", policy_tier="blocking")
            else:
                meta.update(rule_id="vibesec.g3.cors-wildcard", policy_tier="advisory")
        cases[pid] = meta
    for pid in neg:
        meta = {"case_id": f"case-{pid}", "should_flag": False, "packet_sha256": None}
        if include_rule_meta:
            meta.update(rule_id="vibesec.g3.cors-wildcard", policy_tier="advisory")
        cases[pid] = meta
    key = {"cases": cases}

    a_flags = set(pos[:a_pos_catch]) | set(neg[:a_fp])
    c_flags = set(pos[:c_pos_catch]) | set(neg[:c_fp])
    for call in plan["calls"]:
        flag = call["packet_id"] in (c_flags if call["arm"] == "C" else a_flags)
        p = root / call["out"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({
            "provider": call["provider"], "role": call["role"], "data_class": call["data_class"],
            "state": "ran", "model": "m",
            "opinion": {"verdict": "confirm" if flag else "refute", "rationale": "x", "cited_evidence": []},
        }), encoding="utf-8")
    return plan, key


class TestAcceptanceThresholds(unittest.TestCase):
    def test_large_clear_gain_passes_all_thresholds(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            # n_pos=60, n_neg=40: A catches 36/60 (60%), C catches 54/60 (90%, +30pp), C FP=2 (prec=54/56=96.4%)
            plan, key = build_run(root, n_pos=60, n_neg=40, a_pos_catch=36, c_pos_catch=54, c_fp=2, high_risk_count=60)
            rep = compare_reviews.compare(plan, key, root)
            self.assertEqual(rep["status"], "complete")
            c_acc = rep["acceptance"]["arms"]["C"]
            self.assertEqual(c_acc["overall"], "pass")
            self.assertEqual(c_acc["checks"]["precision"]["status"], "pass")
            self.assertEqual(c_acc["checks"]["overall_recall_delta"]["status"], "pass")
            self.assertEqual(c_acc["checks"]["high_risk_recall_delta"]["status"], "pass")
            self.assertGreaterEqual(c_acc["checks"]["precision"]["ci_95"][0], 0.80)
            self.assertGreaterEqual(c_acc["checks"]["overall_recall_delta"]["ci_95"][0], 0.10)
            self.assertGreaterEqual(c_acc["checks"]["high_risk_recall_delta"]["ci_95"][0], 0.0)

    def test_small_sample_is_inconclusive_never_pass(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            # Small sample (n_pos=5): even with +20pp point estimate and 100% precision, CI is too wide → inconclusive
            plan, key = build_run(root, n_pos=5, n_neg=5, a_pos_catch=3, c_pos_catch=4, c_fp=0, high_risk_count=5)
            rep = compare_reviews.compare(plan, key, root)
            c_acc = rep["acceptance"]["arms"]["C"]
            self.assertEqual(c_acc["overall"], "inconclusive")
            self.assertEqual(c_acc["checks"]["precision"]["status"], "inconclusive")
            self.assertEqual(c_acc["checks"]["overall_recall_delta"]["status"], "inconclusive")
            self.assertEqual(c_acc["checks"]["high_risk_recall_delta"]["status"], "inconclusive")

    def test_low_precision_fails_threshold(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            # C catches 50/60 but has 35 FPs → precision = 50/85 = 58.8%, upper bound < 0.80 → fail
            plan, key = build_run(root, n_pos=60, n_neg=40, a_pos_catch=30, c_pos_catch=50, c_fp=35, high_risk_count=60)
            rep = compare_reviews.compare(plan, key, root)
            c_acc = rep["acceptance"]["arms"]["C"]
            self.assertEqual(c_acc["checks"]["precision"]["status"], "fail")
            self.assertEqual(c_acc["overall"], "fail")

    def test_high_risk_regression_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            # A catches 50/60, C catches only 30/60 → high_risk_recall_delta = -0.333, upper < 0 → fail
            plan, key = build_run(root, n_pos=60, n_neg=40, a_pos_catch=50, c_pos_catch=30, c_fp=0, high_risk_count=60)
            rep = compare_reviews.compare(plan, key, root)
            c_acc = rep["acceptance"]["arms"]["C"]
            self.assertEqual(c_acc["checks"]["high_risk_recall_delta"]["status"], "fail")
            self.assertEqual(c_acc["overall"], "fail")

    def test_incomplete_report_forces_inconclusive(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            plan, key = build_run(root, n_pos=60, n_neg=40, a_pos_catch=36, c_pos_catch=54, c_fp=2, high_risk_count=60)
            (root / "out/C/pos-000/C2.json").unlink()
            rep = compare_reviews.compare(plan, key, root)
            self.assertEqual(rep["status"], "incomplete")
            self.assertFalse(rep["acceptance"]["comparable"])
            self.assertEqual(rep["acceptance"]["arms"]["C"]["overall"], "inconclusive")

    def test_missing_rule_metadata_makes_high_risk_inconclusive(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            plan, key = build_run(root, n_pos=60, n_neg=40, a_pos_catch=36, c_pos_catch=54, c_fp=2, include_rule_meta=False)
            rep = compare_reviews.compare(plan, key, root)
            c_acc = rep["acceptance"]["arms"]["C"]
            self.assertEqual(c_acc["checks"]["precision"]["status"], "pass")
            self.assertEqual(c_acc["checks"]["overall_recall_delta"]["status"], "pass")
            self.assertEqual(c_acc["checks"]["high_risk_recall_delta"]["status"], "inconclusive")
            self.assertEqual(c_acc["overall"], "inconclusive")

    def test_paired_diff_ci_zero_discordant_never_collapses_to_zero_width(self):
        ci = compare_reviews.paired_diff_ci(0, 0, 2)
        self.assertIsNotNone(ci)
        self.assertLess(ci[0], 0.0)
        self.assertGreater(ci[1], 0.0)


if __name__ == "__main__":
    unittest.main()
