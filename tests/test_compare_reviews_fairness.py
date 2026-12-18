"""三組比較：人工裁決不得只替多代理組加分（#577，docs/12 §三、§四）。

以前人工裁決只套用在「分歧」上。單模型組沒有分歧，錯誤永遠不會被修正；多代理組的分歧則由人修正。
所以第二個模型就算毫無用處（永遠回答 confirm），多代理組在有裁決時召回率也會是 1.00、單模型組 0.60，
常數模型還被記「新增有效發現」；沒有裁決時，多代理組的召回率只在兩者一致的案例上算（一樣是 1.0）。

模擬（不呼叫任何模型）：20 個案例（10 正例、10 反例），模型 X 的準確率 60%（正例抓到 6 個、反例誤報 4 個），
A = X，B = X＋X，C = X＋「永遠回答 confirm」的常數模型。預期值寫成字面值。
"""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import compare_reviews  # noqa: E402

AGENTS = {"A": [("A1", "model-x", "fx")], "B": [("B1", "model-x", "fx"), ("B2", "model-x", "fx")],
          "C": [("C1", "model-x", "fx"), ("C2", "always-confirm", "fy")]}
POS = [f"pos-{i:02d}" for i in range(10)]
NEG = [f"neg-{i:02d}" for i in range(10)]
X_FLAGS = set(POS[:6]) | set(NEG[:4])        # X：正例抓到 6／10，反例誤報 4／10 → 準確率 12／20 = 60%
MISSED = POS[6:]                             # X 漏掉的 4 個正例


def get(doc, *path):
    """巢狀取值；任何一層不存在 → None（紅燈要是 assertion，不是 KeyError）。"""
    for key in path:
        doc = doc.get(key) if isinstance(doc, dict) else None
    return doc


class Simulation(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.plan = {"data_class": "internal",
                     "arms": {arm: {"label": arm, "families": sorted({f for _, _, f in agents}),
                                    "agents": [{"agent": a, "provider": p, "role": "appsec", "family": f} for a, p, f in agents]}
                              for arm, agents in AGENTS.items()},
                     "calls": [{"arm": arm, "packet_id": pid, "agent": a, "provider": p, "family": f, "role": "appsec",
                                "data_class": "internal", "out": f"out/{arm}/{pid}/{a}.json"}
                               for arm, agents in AGENTS.items() for pid in POS + NEG for a, p, f in agents]}
        self.key = {"cases": {pid: {"case_id": f"case-{pid}", "should_flag": pid in POS, "packet_sha256": None} for pid in POS + NEG}}
        self.verdicts = {}
        for call in self.plan["calls"]:
            flag = True if call["provider"] == "always-confirm" else call["packet_id"] in X_FLAGS
            self.put(call, "confirm" if flag else "refute")

    def put(self, call, verdict):
        path = self.root / call["out"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"provider": call["provider"], "role": call["role"], "data_class": call["data_class"], "state": "ran",
                                    "model": "m", "opinion": {"verdict": verdict, "rationale": "x", "cited_evidence": []}}), encoding="utf-8")

    def set_verdict(self, arm, agent, pid, verdict):
        self.put(next(c for c in self.plan["calls"] if (c["arm"], c["agent"], c["packet_id"]) == (arm, agent, pid)), verdict)

    def compare(self, rulings=None):
        return compare_reviews.compare(self.plan, self.key, self.root, rulings)

    def full_rulings(self):
        """人把 C 組每一個分歧都裁決成正確答案（X 判 clear 的 4 個正例與 6 個反例）。"""
        return {f"C/{pid}": ("flag" if pid in POS else "clear") for pid in POS + NEG if pid not in X_FLAGS}

    # ---- 驗收條件：常數模型的模擬不再顯示多代理組優於單模型組
    def assert_no_gain(self, rep):
        for arm in "ABC":
            with self.subTest(arm=arm):
                pre = get(rep, "arms", arm, "pre_ruling") or {}
                self.assertEqual((pre.get("TP"), pre.get("FP"), pre.get("recall"), pre.get("recall_n"), pre.get("precision")),
                                 (6, 4, 0.6, 10, 0.6), f"{arm} 組裁決前的數字")
        for arm in "BC":
            with self.subTest(vs_single=arm):
                vs = get(rep, "vs_single", arm) or {}
                self.assertEqual((vs.get("recall_delta"), vs.get("precision_delta"), vs.get("better_than_single")), (0.0, 0.0, False))
        self.assertEqual(rep.get("additional_valid_vs_single"), {}, "常數模型不得被記新增有效發現")

    def test_with_full_rulings_the_multi_agent_arm_is_not_better(self):
        rep = self.compare(self.full_rulings())
        self.assertEqual(rep["status"], "complete")
        self.assert_no_gain(rep)

    def test_without_rulings_the_multi_agent_arm_is_not_better(self):
        rep = self.compare()
        self.assertEqual(rep["status"], "pending_human")
        self.assert_no_gain(rep)

    def test_rulings_do_not_change_the_pre_ruling_numbers(self):
        self.assertEqual(get(self.compare(), "arms", "C", "pre_ruling"), get(self.compare(self.full_rulings()), "arms", "C", "pre_ruling"))
        self.assertIsNotNone(get(self.compare(), "arms", "C", "pre_ruling"))

    # ---- 裁決後的數字與人工成本另外列出
    def test_after_ruling_numbers_are_reported_separately(self):
        rep = self.compare(self.full_rulings())
        after = get(rep, "arms", "C", "after_ruling") or {}
        self.assertEqual((after.get("TP"), after.get("FP"), after.get("FN"), after.get("TN"), after.get("recall"), after.get("human_decisions")),
                         (10, 4, 0, 6, 1.0, 10))
        self.assertEqual(get(rep, "arms", "A", "after_ruling", "human_decisions"), 0)
        self.assertEqual(get(rep, "arms", "A", "after_ruling", "recall"), 0.6)

    def test_human_workload_is_reported_per_arm(self):
        rep = self.compare(self.full_rulings())
        self.assertEqual(get(rep, "arms", "C", "human"), {"requires_human": 10, "ruled": 10, "unresolved": 0})
        self.assertEqual(get(rep, "arms", "A", "human"), {"requires_human": 0, "ruled": 0, "unresolved": 0})
        self.assertEqual(get(rep, "arms", "B", "human"), {"requires_human": 0, "ruled": 0, "unresolved": 0})
        self.assertEqual(get(self.compare(), "arms", "C", "human"), {"requires_human": 10, "ruled": 0, "unresolved": 10})

    def test_escalated_cases_stay_in_the_recall_denominator(self):
        """沒有裁決時，C 組的召回率不能只在兩者一致的案例上算（以前是 6／6 = 1.0）。"""
        pre = get(self.compare(), "arms", "C", "pre_ruling") or {}
        self.assertEqual((pre.get("FN"), pre.get("TN"), pre.get("escalated_positives"), pre.get("escalated_negatives")), (0, 0, 4, 6))
        self.assertEqual(pre.get("recall_n"), 10)

    def test_flags_that_needed_a_human_are_listed_but_not_counted(self):
        rep = self.compare(self.full_rulings())
        self.assertEqual(rep.get("flagged_but_needed_human"), {"C2": sorted(f"case-{p}" for p in MISSED)})

    # ---- 對照：第二個模型真的有用時，增益要看得到（檢查不是把所有增益都抹掉）
    def test_a_useful_second_model_still_shows_a_gain(self):
        """X 在 C 組的獨立呼叫與第二個模型都抓到 A 漏掉的兩個正例；第二個模型對反例照實判 clear。"""
        for call in self.plan["calls"]:
            if call["arm"] == "C" and call["agent"] == "C2":
                self.put(call, "confirm" if call["packet_id"] in POS else "refute")
        for pid in MISSED[:2]:
            self.set_verdict("C", "C1", pid, "confirm")
        rep = self.compare()
        pre = get(rep, "arms", "C", "pre_ruling") or {}
        self.assertEqual((pre.get("TP"), pre.get("recall"), pre.get("recall_n")), (8, 0.8, 10))
        self.assertEqual(get(rep, "vs_single", "C", "recall_delta"), 0.2)
        self.assertIs(get(rep, "vs_single", "C", "better_than_single"), True)
        self.assertEqual(rep.get("additional_valid_vs_single"), {"C2": sorted(f"case-{p}" for p in MISSED[:2])},
                         "C1 與 A1 是同一個 provider／角色，不是新的 agent；只有 C2 記新增")

    def test_higher_recall_with_lower_precision_is_not_better(self):
        """C 組兩個 agent 都永遠回答 confirm：召回率 1.0，但反例全部誤報、精確率 0.5（A 是 0.6）→ 不算優於單模型。"""
        for call in self.plan["calls"]:
            if call["arm"] == "C":
                self.put(call, "confirm")
        vs = get(self.compare(), "vs_single", "C") or {}
        self.assertEqual((vs.get("recall_delta"), vs.get("precision_delta"), vs.get("better_than_single")), (0.4, -0.1, False))

    def test_incomplete_arms_are_not_compared(self):
        (self.root / "out/C/pos-00/C2.json").unlink()
        rep = self.compare()
        self.assertEqual(rep["status"], "incomplete")
        vs = get(rep, "vs_single", "C") or {}
        self.assertEqual((vs.get("recall_delta"), vs.get("better_than_single")), (None, None))
        self.assertIn("分母", vs.get("note") or "")


if __name__ == "__main__":
    unittest.main()
