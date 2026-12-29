"""Nightly 報告彙整測試（#350）：nightly_g1_gate、gate_verdict --report-only --hypothetical、build_reports 與 ci_invariants。"""
from __future__ import annotations
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

import yaml
from jsonschema import Draft202012Validator

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports     # noqa: E402
import ci_invariants     # noqa: E402
import gate_verdict      # noqa: E402
import nightly_g1_gate   # noqa: E402
from vibesec_policy import temp_policy_root  # noqa: E402

GATE_SCHEMA = Draft202012Validator(
    json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")),
    format_checker=Draft202012Validator.FORMAT_CHECKER,
)
FINDING_SCHEMA = Draft202012Validator(
    json.loads((ROOT / "schemas/finding.schema.json").read_text(encoding="utf-8")),
    format_checker=Draft202012Validator.FORMAT_CHECKER,
)


class NightlyG1GateTests(unittest.TestCase):
    def test_missing_check_summary_marks_control_untested_and_g1_incomplete(self):
        ok_sum = {"status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 0}}
        for missing_key, want_ctrl in (("kev", "ASVS5-V15.2"), ("maintenance", "ASVS5-V15.2"), ("provenance", "ASVS5-V15.1")):
            with self.subTest(missing=missing_key):
                checks = {k: (None, f"{k} 缺席") if k == missing_key else (ok_sum, None)
                          for k in ("kev", "maintenance", "provenance")}
                g = nightly_g1_gate.build_g1_gate(checks, {"grype": (True, None), "trivy": (True, None)}, commit="0" * 40)
                self.assertEqual(list(GATE_SCHEMA.iter_errors(g)), [])
                self.assertEqual(g["status"], "incomplete")
                cov = {c["control_id"]: c["state"] for c in g["coverage"]}
                self.assertEqual(cov[want_ctrl], "untested")


class NightlyReportsEndToEndTests(unittest.TestCase):
    def test_builds_four_reports_with_g1_g2_g3_findings_and_hypothetical_verdict(self):
        with temp_policy_root() as root, tempfile.TemporaryDirectory() as d, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            D = pathlib.Path(d)
            # G1 gate（含 1 筆 KEV blocking）
            kev_sum = {"status": "fail", "status_reason": "KEV 命中", "findings_count": {"blocking": 1, "advisory": 0}}
            ok_sum = {"status": "pass", "status_reason": None, "findings_count": {"blocking": 0, "advisory": 0}}
            g1_gate = nightly_g1_gate.build_g1_gate(
                {"kev": (kev_sum, None), "maintenance": (ok_sum, None), "provenance": (ok_sum, None)},
                {"grype": (True, None), "trivy": (True, None)}, commit="a" * 40,
            )
            g2_gate = {"gate": "G2", "status": "pass", "status_reason": None, "mode": "enforce", "risk_tier": "L3",
                       "scope": "full", "diff_base": None, "commit": "a" * 40,
                       "started_at": "2026-12-29T08:00:00+00:00", "finished_at": "2026-12-29T08:01:00+00:00",
                       "tools": [{"name": "gitleaks", "version": "8.28.0", "state": "ran", "exit_code": 0,
                                  "output_ref": None, "duration_seconds": None}],
                       "findings_count": {"blocking": 0, "advisory": 0},
                       "coverage": [{"control_id": "ASVS5-V13.3", "state": "pass", "reason": None}]}
            g3_gate = {"gate": "G3", "status": "incomplete", "status_reason": "缺 checkov、trivy", "mode": "enforce",
                       "risk_tier": "L3", "scope": "full", "diff_base": None, "commit": "a" * 40,
                       "started_at": "2026-12-29T08:00:00+00:00", "finished_at": "2026-12-29T08:01:00+00:00",
                       "tools": [{"name": "semgrep", "version": "1.179.0", "state": "ran", "exit_code": 0,
                                  "output_ref": None, "duration_seconds": None},
                                 {"name": "checkov", "version": None, "state": "missing", "exit_code": None,
                                  "output_ref": None, "duration_seconds": None}],
                       "findings_count": {"blocking": 0, "advisory": 1},
                       "coverage": [{"control_id": "ASVS5-V1.2", "state": "pass", "reason": None},
                                    {"control_id": "ASVS5-V13.1", "state": "untested", "reason": "缺 checkov、trivy"}]}
            (D / "g1.json").write_text(json.dumps(g1_gate), encoding="utf-8")
            (D / "g2.json").write_text(json.dumps(g2_gate), encoding="utf-8")
            (D / "g3.json").write_text(json.dumps(g3_gate), encoding="utf-8")

            g1_kev_sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "vibesec-g1-kev", "version": "1.0.0"}}, "results": [
                {"ruleId": "vibesec.g1.kev-hit", "message": {"text": "kev hit"},
                 "properties": {"policy_tier": "blocking", "cve": "CVE-2021-44228", "kev": True, "kev_date": "2021-12-10"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}}}]}]}]}
            g3_sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "version": "1.179.0"}}, "results": [
                {"ruleId": "vibesec.g3.actions-curl-pipe-shell", "message": {"text": "curl pipe"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/x.yml"}, "region": {"startLine": 5}}}]}]}]}
            (D / "g1-kev.sarif").write_text(json.dumps(g1_kev_sarif), encoding="utf-8")
            (D / "g3.sarif").write_text(json.dumps(g3_sarif), encoding="utf-8")

            # gate_verdict --report-only --hypothetical：exit 0，但假設判定算出 enforce exit 1（G1 blocking）
            verdict_path = D / "verdict.json"
            vrc = gate_verdict.main([
                "enforce", "--trusted-root", str(ROOT),
                "--report-only", "nightly 不做阻擋判定", "--hypothetical",
                "--partial", "nightly 只執行 G1–G3",
                "--gate", f"G1={D / 'g1.json'}", "--gate", f"G2={D / 'g2.json'}", "--gate", f"G3={D / 'g3.json'}",
                "--json-out", str(verdict_path),
            ])
            self.assertEqual(vrc, 0)
            vdoc = json.loads(verdict_path.read_text(encoding="utf-8"))
            self.assertEqual(vdoc["exit_code"], 0)
            self.assertIn("nightly 不做阻擋判定", vdoc["reason"])
            self.assertIsNotNone(vdoc["hypothetical"])
            self.assertEqual(vdoc["hypothetical"]["exit_code"], 1, vdoc["hypothetical"])

            # build_reports 產出四份報告
            out_dir = D / "nightly"
            brc = build_reports.main([
                "--gate", f"G1={D / 'g1.json'}", "--gate", f"G2={D / 'g2.json'}", "--gate", f"G3={D / 'g3.json'}",
                "--sarif", f"G1:vibesec-g1-kev={D / 'g1-kev.sarif'}",
                "--sarif", f"G3:semgrep={D / 'g3.sarif'}",
                "--verdict", str(verdict_path),
                "--not-included-reason", "nightly 不執行此閘門",
                "--header-note", "nightly 涵蓋閘門：G1、G2、G3",
                "--scope", "full", "--out-dir", str(out_dir),
            ], policy_root=root)
            self.assertEqual(brc, 0)
            for name in build_reports.OUTPUTS.values():
                self.assertTrue((out_dir / name).is_file(), name)

            fdoc = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
            gates_seen = {f["gate"] for f in fdoc["findings"]}
            self.assertEqual(gates_seen, {"G1", "G3"})
            for f in fdoc["findings"]:
                self.assertEqual(list(FINDING_SCHEMA.iter_errors(f)), [])

            md = (out_dir / "summary.md").read_text(encoding="utf-8")
            self.assertIn("nightly 涵蓋閘門", md)
            self.assertIn("- G0：nightly 不執行此閘門", md)
            self.assertIn("- G4：nightly 不執行此閘門", md)
            self.assertIn("- G5：nightly 不執行此閘門", md)
            self.assertIn("- G6：nightly 不執行此閘門", md)
            self.assertIn("缺 checkov、trivy", md)
            self.assertIn("nightly 不做阻擋判定", md)
            self.assertIn(f"假設判定（enforce）：{vdoc['hypothetical']['exit_code']}", md)


class NightlyReportsWiringTests(unittest.TestCase):
    def test_real_nightly_workflow_passes_wiring(self):
        wf = yaml.safe_load((ROOT / ".github/workflows/nightly-full.yml").read_text(encoding="utf-8"))
        self.assertEqual(ci_invariants.nightly_reports_wiring(wf), [])

    def test_rejects_inline_continue_on_error_and_missing_build_reports(self):
        bad_inline = {"jobs": {"nightly-reports": {"if": "always()", "steps": [
            {"name": "r", "run": "python3 -I - <<'EOF'\n# build_reports.py\nEOF\n"},
            {"name": "u", "with": {"name": "vibesec-nightly-reports"}},
        ]}}}
        bad_coe = {"jobs": {"nightly-reports": {"if": "always()", "steps": [
            {"name": "r", "continue-on-error": True, "run": "python3 -I scripts/build_reports.py --out-dir o\n"},
            {"name": "u", "with": {"name": "vibesec-nightly-reports"}},
        ]}}}
        bad_missing = {"jobs": {"g1-full": {"steps": []}}}
        self.assertTrue(any("inline" in m for m in ci_invariants.nightly_reports_wiring(bad_inline)))
        self.assertTrue(any("continue-on-error" in m for m in ci_invariants.nightly_reports_wiring(bad_coe)))
        self.assertTrue(any("build_reports.py" in m for m in ci_invariants.nightly_reports_wiring(bad_missing)))


if __name__ == "__main__":
    unittest.main()
