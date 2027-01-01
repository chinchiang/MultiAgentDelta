"""受信任安裝和工作區安裝都要遵守 Python 執行順序（#711）。"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import ci_invariants as ci


class TrustedInstallation(unittest.TestCase):
    def test_trusted_install_requires_python_and_counts_for_g4(self):
        steps = [{"uses": "./_trusted/.github/actions/vibesec-pip-install"},
                 {"run": "python3 -I _trusted/scripts/g4_static.py"}]
        wf = {"jobs": {"scan": {"steps": steps}}}
        self.assertTrue(ci.pip_install_without_setup_python(wf))
        steps.insert(0, {"uses": "actions/setup-python@" + "a" * 40})
        self.assertEqual([], ci.pip_install_without_setup_python(wf))
        self.assertEqual([], ci.g4_static_before_locked_install(wf))
