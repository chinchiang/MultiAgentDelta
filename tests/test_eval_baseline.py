"""evals/baseline.yaml 與評測案例的一致性（#469）：run_evals.baseline_gaps，由 validate.py 呼叫。預期值寫成字面值。"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import run_evals  # noqa: E402


class BaselineGapsTest(unittest.TestCase):
    def gaps(self, case_ids, baseline):
        try:
            return run_evals.baseline_gaps(case_ids, baseline)
        except Exception as e:   # 紅燈要是 FAIL：baseline 缺 executed 或是空檔也不能崩潰
            self.fail(f"baseline_gaps 拋出 {type(e).__name__}（{e}）")

    def test_complete_baseline_has_no_gaps(self):
        self.assertEqual(self.gaps(["a", "b"], {"executed": ["a", "b"]}), ([], []))

    def test_case_missing_from_baseline_is_reported_sorted(self):
        # #469 的實例：新增案例後沒有補進 baseline
        self.assertEqual(self.gaps(["g3-x-pos-02", "a", "g3-x-pos-01"], {"executed": ["a"]}),
                         ([], ["g3-x-pos-01", "g3-x-pos-02"]))

    def test_baseline_entry_without_a_case_is_reported(self):
        self.assertEqual(self.gaps(["a"], {"executed": ["a", "gone-01"]}), (["gone-01"], []))

    def test_both_directions_at_once(self):
        self.assertEqual(self.gaps(["a", "new"], {"executed": ["a", "old"]}), (["old"], ["new"]))

    def test_empty_or_missing_executed_lists_every_case(self):
        for baseline in ({}, {"executed": None}, None):
            with self.subTest(baseline=baseline):
                self.assertEqual(self.gaps(["b", "a"], baseline), ([], ["a", "b"]))

    def test_case_without_str_id_is_skipped(self):
        # 案例檔缺 id（None）或寫成 `id: 469`（int）時，這種案例另有「id 與檔名不一致」的錯誤，這裡略過、不能崩潰
        self.assertEqual(self.gaps(["b", None, 469, "a"], {"executed": ["a"]}), ([], ["b"]))

    def test_non_str_baseline_entry_is_still_reported(self):
        # baseline 手誤寫成數字也要列出（不能因為和 str 混在一起排序而崩潰，也不能靜默略過）
        self.assertEqual(self.gaps(["a"], {"executed": ["a", 7, "z"]}), ([7, "z"], []))


if __name__ == "__main__":
    unittest.main()
