"""發布工作流程採信的證據與簽章範圍（#702）。"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants as ci
import cra_evidence


class ReleaseTrust(unittest.TestCase):
    def setUp(self):
        self.doc = yaml.safe_load((ROOT / ".github/workflows/release-cra-evidence.yml").read_text(encoding="utf-8"))
        self.steps = self.doc["jobs"]["collect-evidence"]["steps"]

    def test_checkout_reports_cannot_supply_gate_results(self):
        with tempfile.TemporaryDirectory() as d:
            reports = Path(d) / "reports"
            reports.mkdir()
            findings = reports / "findings.json"
            findings.write_text('{"findings":[]}', encoding="utf-8")
            gates = {}
            for g in cra_evidence.REQUIRED_GATES:
                gates[g] = reports / f"{g.lower()}-gate.json"
                gates[g].write_text(json.dumps({"gate": g, "status": "pass"}), encoding="utf-8")
            for step in self.steps:
                if step.get("id") == "evidence":
                    break
                if step.get("id") == "clean":
                    cleanup = "rm -rf -- reports _trusted\nmkdir reports"
                    self.assertEqual(step["run"].strip(), cleanup)
                    subprocess.run(["bash", "-eo", "pipefail", "-c", cleanup], cwd=d, check=True, env={"PATH": "/usr/bin:/bin"})
            sbom = reports / "sbom.cdx.json"
            sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.5"}', encoding="utf-8")
            result = cra_evidence.build_manifest(commit="a"*40, release_tag="v1.0", sbom_path=sbom,
                                                 findings_path=findings, gate_paths=gates)
            self.assertEqual(result["verdict"], "incomplete")
            self.assertFalse(findings.exists())

    def test_uses_trusted_checker_and_schema(self):
        action = next(step for step in self.steps if step.get("id") == "evidence")
        self.assertIn("python3 -I _trusted/scripts/cra_evidence.py", action["run"])
        self.assertIn("_trusted/schemas/cra-evidence.schema.json", action["run"])
        self.assertEqual(ci.release_evidence_wiring(self.doc), [])
        action["run"] = action["run"].replace("_trusted/scripts/", "scripts/")
        self.assertTrue(ci.release_evidence_wiring(self.doc))

    def test_attest_only_trusted_refs(self):
        job = self.doc["jobs"]["attest-evidence"]
        self.assertIn("refs/tags/", job["if"])
        self.assertFalse(ci.attestation_ref_problems(self.doc))
        job["if"] += " || always()"
        self.assertTrue(ci.attestation_ref_problems(self.doc))
