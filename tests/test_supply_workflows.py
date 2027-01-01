"""夜間及發布流程須核對 SBOM，固定執行映像。"""
import pathlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


def workflow(name):
    return (ROOT / ".github/workflows" / (name + ".yml")).read_text()


class SupplyWorkflows(unittest.TestCase):
    def test_validated_sbom(self):
        for name in ("nightly-full", "release-cra-evidence"):
            with self.subTest(name=name):
                text = workflow(name)
                self.assertTrue("scripts/g1_sbom.py --target" in text)
                self.assertFalse("syft dir:." in text)
                self.assertLess(text.index("scripts/g1_sbom.py --target"), text.index("sha256sum reports/sbom.cdx.json"))

    def test_action_images(self):
        for name in ("nightly-full", "pr-gates"):
            with self.subTest(name=name):
                text = workflow(name)
                images = re.findall(r"uses: docker://ghcr.io/bridgecrewio/checkov:(\S+)", text)
                self.assertEqual(len(images), 1)
                version, sep, digest = images[0].partition("@sha256:")
                self.assertTrue(sep)
                self.assertRegex(digest, "^[0-9a-f]{64}$")
                self.assertIn("checkov==" + version, (ROOT / "requirements-evals.in").read_text().splitlines())

    def test_zap(self):
        text = workflow("staging-blackbox")
        matches = re.findall(r"ZAP_IMAGE: (\S+)", text)
        self.assertEqual(len(matches), 2)
        self.assertEqual(len(set(matches)), 1)
        self.assertRegex(matches[0], r"@sha256:[a-f0-9]{64}$")
        self.assertIn(matches[0], (ROOT / "scripts/run_evals.py").read_text())
