"""staging-blackbox.yml workflow_call 上線前閘門不變式測試（#543）。"""
import copy
import pathlib
import sys
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402


class TestStagingWorkflowCall(unittest.TestCase):
    def setUp(self):
        self.wf = yaml.safe_load((ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8"))

    def test_real_workflow_passes_invariant(self):
        self.assertEqual(ci_invariants.staging_workflow_call_wiring(self.wf), [])

    def test_missing_workflow_call_is_flagged(self):
        mut = copy.deepcopy(self.wf)
        on_key = "on" if "on" in mut else True
        mut[on_key].pop("workflow_call", None)
        errs = ci_invariants.staging_workflow_call_wiring(mut)
        self.assertTrue(any("workflow_call" in e for e in errs), errs)

    def test_target_url_input_on_workflow_call_is_rejected(self):
        mut = copy.deepcopy(self.wf)
        on_key = "on" if "on" in mut else True
        mut[on_key]["workflow_call"]["inputs"] = {"target_url": {"type": "string", "required": False}}
        errs = ci_invariants.staging_workflow_call_wiring(mut)
        self.assertTrue(any("target_url" in e for e in errs), errs)

    def test_missing_target_guard_is_flagged(self):
        mut = copy.deepcopy(self.wf)
        for job in mut["jobs"].values():
            for st in job.get("steps") or []:
                if isinstance(st.get("run"), str):
                    st["run"] = st["run"].replace("target_guard.py check", "echo skip")
        errs = ci_invariants.staging_workflow_call_wiring(mut)
        self.assertTrue(any("target_guard.py" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
