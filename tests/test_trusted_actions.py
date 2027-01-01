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

    def test_pr_actions_and_write_jobs(self):
        import yaml
        workflows = pathlib.Path(__file__).resolve().parents[1] / ".github/workflows"
        for path in workflows.glob("*.yml"):
            doc = yaml.safe_load(path.read_text())
            events = doc.get("on", doc.get(True))
            if not any(name in events for name in ("pull_request", "pull_request_review")):
                continue
            for name, job in doc["jobs"].items():
                with self.subTest(workflow=path.name, job=name):
                    ready = False
                    for step in job["steps"]:
                        uses = step.get("uses", "")
                        if uses.startswith("actions/checkout@"):
                            self.assertNotEqual((job.get("permissions") or {}).get("pull-requests"), "write")
                            opts = step.get("with", {})
                            ready = (opts.get("path") == "_trusted" and opts.get("ref") == ci.TRUSTED_REF_EXPR
                                     and opts.get("persist-credentials") is False and "if" not in step
                                     and not step.get("continue-on-error"))
                        if uses.startswith("./"):
                            self.assertTrue(ready, uses)
                            self.assertIn(uses, (ci.TRUSTED_PIP_INSTALL_ACTION, "./_trusted/.github/actions/vibesec-trusted"))
