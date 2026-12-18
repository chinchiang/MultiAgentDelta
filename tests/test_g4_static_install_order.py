"""G4 靜態檢查要在雜湊鎖定安裝之後執行（#587）：g4_static.py 用的 PyYAML 不能是 runner 映像內未釘選的那一份。"""
import pathlib
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants as ci  # noqa: E402

PIP = {"name": "安裝", "uses": ci.PIP_INSTALL_ACTION}
RUN = {"name": "G4 靜態", "run": "python3 -I _trusted/scripts/g4_static.py --target . --out reports\n"}


def wf(*steps):
    return {"jobs": {"j": {"steps": list(steps)}}}


class G4StaticInstallOrder(unittest.TestCase):
    def test_static_before_install_is_reported(self):
        self.assertEqual(ci.g4_static_before_locked_install(wf(RUN, PIP)), ["j「G4 靜態」"])

    def test_no_install_at_all_is_reported(self):
        self.assertEqual(ci.g4_static_before_locked_install(wf(RUN)), ["j「G4 靜態」"])

    def test_install_first_passes(self):
        self.assertEqual(ci.g4_static_before_locked_install(wf(PIP, RUN)), [])

    def test_always_install_counts(self):
        self.assertEqual(ci.g4_static_before_locked_install(wf(dict(PIP, **{"if": "always()"}), RUN)), [])

    def test_conditional_install_does_not_count(self):
        cond = dict(PIP, **{"if": "github.event_name == 'push'"})
        self.assertEqual(ci.g4_static_before_locked_install(wf(cond, RUN)), ["j「G4 靜態」"])

    def test_install_in_another_job_does_not_count(self):
        w = {"jobs": {"a": {"steps": [PIP]}, "j": {"steps": [RUN]}}}
        self.assertEqual(ci.g4_static_before_locked_install(w), ["j「G4 靜態」"])

    def test_other_pip_action_does_not_count(self):
        other = {"name": "裝", "run": "python3 -I -m pip install pyyaml"}
        self.assertEqual(ci.g4_static_before_locked_install(wf(other, RUN)), ["j「G4 靜態」"])

    def test_comment_mention_is_not_a_run(self):
        c = {"name": "說明", "run": "# g4_static.py 之後再跑\necho ok\n"}
        self.assertEqual(ci.g4_static_before_locked_install(wf(c, PIP)), [])

    def test_repo_workflows_install_before_static(self):
        for f in sorted((ROOT / ".github/workflows").glob("*.yml")):
            with self.subTest(workflow=f.name):
                doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
                self.assertEqual(ci.g4_static_before_locked_install(doc), [])


if __name__ == "__main__":
    unittest.main()
