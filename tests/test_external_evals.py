"""外部真實評測樣本清單驗證與獨立計分測試（#373）。"""
import pathlib
import shutil
import sys
import tempfile
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_external_evals  # noqa: E402


class TestExternalEvals(unittest.TestCase):
    def test_repo_manifest_passes(self):
        self.assertEqual(run_external_evals.manifest_problems(ROOT), [])

    def test_rejects_sha256_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            dst = pathlib.Path(d)
            shutil.copytree(ROOT / "evals/external", dst / "evals/external")
            sample = next((dst / "evals/external/samples").glob("*.py"))
            sample.write_text(sample.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
            errs = run_external_evals.manifest_problems(dst)
            self.assertTrue(any("sha256" in e for e in errs), errs)

    def test_rejects_disallowed_license(self):
        with tempfile.TemporaryDirectory() as d:
            dst = pathlib.Path(d)
            shutil.copytree(ROOT / "evals/external", dst / "evals/external")
            mp = dst / "evals/external/manifest.yaml"
            doc = yaml.safe_load(mp.read_text(encoding="utf-8"))
            doc["samples"][0]["license"] = "Proprietary"
            mp.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
            errs = run_external_evals.manifest_problems(dst)
            self.assertTrue(any("授權" in e for e in errs), errs)

    def test_score_results_computes_independent_metrics(self):
        rep = run_external_evals.score_results([
            {"id": "1", "status": "TP"},
            {"id": "2", "status": "TP"},
            {"id": "3", "status": "FN"},
            {"id": "4", "status": "TN"},
            {"id": "5", "status": "FP"},
        ])
        self.assertEqual(rep["benchmark"], "external_samples")
        self.assertAlmostEqual(rep["recall"], 0.6667, places=4)
        self.assertAlmostEqual(rep["precision"], 0.6667, places=4)
        self.assertIsNotNone(rep["recall_95_interval"])
        self.assertIsNotNone(rep["precision_95_interval"])

    def test_selftest_passes(self):
        self.assertEqual(run_external_evals.selftest(), [])


if __name__ == "__main__":
    unittest.main()
