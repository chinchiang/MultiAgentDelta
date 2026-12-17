"""檢查 CI 使用的實際鎖定檔與安裝步驟。"""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class SupplyChainTest(unittest.TestCase):
    def test_promptfoo_integrity(self):
        tool = ROOT / "config/promptfoo/tool"
        manifest = json.loads((tool / "package.json").read_text())
        lock = json.loads((tool / "package-lock.json").read_text())
        packages = lock["packages"]
        self.assertEqual(packages[""]["dependencies"], manifest["dependencies"])
        for name, version in manifest["dependencies"].items():
            self.assertEqual(packages["node_modules/" + name]["version"], version)
        for name, package in packages.items():
            if name:
                self.assertTrue(package["resolved"].startswith("https://registry.npmjs.org/"), name)
                self.assertRegex(package["integrity"], r"^sha512-[A-Za-z0-9+/]{86}==$", name)

    def test_promptfoo_install_is_separate(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/staging-blackbox.yml").read_text())
        steps = workflow["jobs"]["blackbox"]["steps"]
        by_id = {s["id"]: s for s in steps if "id" in s}
        install = by_id["pf_install"]
        self.assertNotIn("secrets.", str(install))
        self.assertIn("_trusted/config/promptfoo/tool/{package.json,package-lock.json}", install["run"])
        self.assertIn("npm ci --ignore-scripts --omit=optional", install["run"])
        for name in ("pfeval", "pfred"):
            step = by_id[name]
            self.assertLess(steps.index(install), steps.index(step))
            self.assertIn("steps.pf_install.outcome == 'success'", step["if"])
            self.assertIn('"$RUNNER_TEMP/promptfoo/node_modules/.bin/promptfoo"', step["run"])
            self.assertNotIn("npx", step["run"])

    def test_trusted_install_rejects_workspace_fallback(self):
        action = yaml.safe_load((ROOT / ".github/actions/vibesec-pip-install/action.yml").read_text())
        code = action["runs"]["steps"][0]["run"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements-ci.txt"
            path.touch()
            trusted = Path(tmp) / "_trusted"
            trusted.mkdir()
            for req, symlink in ((path.name, False), ("../" + path.name, False), (path.name, True)):
                if symlink:
                    (trusted / path.name).symlink_to(path)
                result = subprocess.run(["/bin/bash", "-ec", code], cwd=tmp, capture_output=True,
                                        env={"SOURCE": "trusted", "REQ": req, "PATH": "/nonexistent"})
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_reviewers_only_have_read_tools(self):
        for role in ("architecture", "appsec", "identity", "supplychain"):
            agent = ROOT / ".claude/agents" / f"vibesec-{role}.md"
            config = yaml.safe_load(agent.read_text().split("---", 2)[1])
            self.assertEqual({s.strip() for s in config["tools"].split(",")}, {"Read", "Grep", "Glob"})
