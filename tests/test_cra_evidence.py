"""EU CRA 發布證據包（cra-evidence-manifest.json）測試（#394）。"""
import json
import pathlib
import sys
import tempfile
import unittest
from jsonschema import Draft202012Validator

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cra_evidence  # noqa: E402


class TestCraEvidence(unittest.TestCase):
    def setUp(self):
        self.schema = Draft202012Validator(
            json.loads((ROOT / "schemas/cra-evidence.schema.json").read_text(encoding="utf-8")),
            format_checker=Draft202012Validator.FORMAT_CHECKER,
        )
        self.commit = "b" * 40

    def _make_clean_inputs(self, root: pathlib.Path, *, g5_status: str = "pass", findings: list | None = None):
        sbom = root / "sbom.cdx.json"
        sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.5"}', encoding="utf-8")
        fp = root / "findings.json"
        fp.write_text(json.dumps({"findings": findings or []}), encoding="utf-8")
        gates = {}
        for g, st in (("G1", "pass"), ("G3", "pass"), ("G5", g5_status)):
            p = root / f"{g}.json"
            p.write_text(json.dumps({"gate": g, "status": st, "tools": [{"name": f"tool-{g}", "version": "1.0"}]}), encoding="utf-8")
            gates[g] = p
        return sbom, fp, gates

    def test_pass_verdict_matches_schema(self):
        with tempfile.TemporaryDirectory() as d:
            sbom, fp, gates = self._make_clean_inputs(pathlib.Path(d))
            m = cra_evidence.build_manifest(commit=self.commit, release_tag="v1.2.3", sbom_path=sbom, findings_path=fp, gate_paths=gates)
            self.assertEqual(m["verdict"], "pass")
            self.assertEqual(list(self.schema.iter_errors(m)), [])

    def test_missing_sbom_or_incomplete_gate_is_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            sbom, fp, gates = self._make_clean_inputs(root, g5_status="incomplete")
            m = cra_evidence.build_manifest(commit=self.commit, release_tag="v1.2.3", sbom_path=sbom, findings_path=fp, gate_paths=gates)
            self.assertEqual(m["verdict"], "incomplete")
            self.assertEqual(list(self.schema.iter_errors(m)), [])

            sbom.unlink()
            m2 = cra_evidence.build_manifest(commit=self.commit, release_tag="v1.2.3", sbom_path=sbom, findings_path=fp, gate_paths=gates)
            self.assertEqual(m2["verdict"], "incomplete")

    def test_unrebutted_kev_or_blocking_is_fail_and_refuted_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            kev_f = {
                "id": "VS-20261231-11112222", "gate": "G1", "rule_id": "vibesec.g1.kev-hit",
                "cve": "CVE-2021-44228", "cvss_version": "4.0", "cvss_vector": None, "cvss_score": None,
                "epss": 0.97, "epss_date": "2026-12-31", "kev": True, "kev_date": "2021-12-10",
                "validation_status": "pending", "policy_tier": "blocking",
            }
            sbom, fp, gates = self._make_clean_inputs(root, findings=[kev_f])
            m_fail = cra_evidence.build_manifest(commit=self.commit, release_tag="v1.2.3", sbom_path=sbom, findings_path=fp, gate_paths=gates)
            self.assertEqual(m_fail["verdict"], "fail")
            self.assertEqual(m_fail["summary"]["kev_unrebutted"], 1)
            self.assertEqual(list(self.schema.iter_errors(m_fail)), [])

            # 反駁後不計入 fail
            kev_refuted = dict(kev_f, validation_status="refuted")
            fp.write_text(json.dumps({"findings": [kev_refuted]}), encoding="utf-8")
            m_ok = cra_evidence.build_manifest(commit=self.commit, release_tag="v1.2.3", sbom_path=sbom, findings_path=fp, gate_paths=gates)
            self.assertEqual(m_ok["verdict"], "pass")

    def test_g5_not_applicable_is_allowed_for_pass(self):
        with tempfile.TemporaryDirectory() as d:
            sbom, fp, gates = self._make_clean_inputs(pathlib.Path(d), g5_status="not_applicable")
            m = cra_evidence.build_manifest(commit=self.commit, release_tag="v1.2.3", sbom_path=sbom, findings_path=fp, gate_paths=gates)
            self.assertEqual(m["verdict"], "pass")

    def test_selftest_passes(self):
        self.assertEqual(cra_evidence.selftest(), [])


if __name__ == "__main__":
    unittest.main()
