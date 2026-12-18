"""SBOM 來源證明只採信 main 簽的證明（#509）。

以前 gh attestation verify 只帶 --signer-workflow：任何分支 dispatch 的 nightly-full.yml 都有簽章權限，能替任意檔案
簽出會通過 G1 驗證的證明。現在驗證帶 --source-ref refs/heads/main 與 --deny-self-hosted-runners，簽章 job 也只在 main 執行。
"""
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402
import g1_provenance  # noqa: E402

NIGHTLY = ROOT / ".github" / "workflows" / "nightly-full.yml"


class GhVerifyPinsTheSourceRef(unittest.TestCase):
    def argv(self, *args):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(g1_provenance.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(g1_provenance.subprocess, "run",
                                  return_value=subprocess.CompletedProcess([], 0, "[]", "")) as run:
            sb = pathlib.Path(d, "sbom.json")
            sb.write_text("{}")
            g1_provenance.gh_verify(sb, "o/r", "o/r/.github/workflows/nightly-full.yml", *args)
            return run.call_args[0][0]

    def test_default_is_main_and_self_hosted_runners_are_denied(self):
        argv = self.argv()
        self.assertEqual(argv[argv.index("--source-ref") + 1], "refs/heads/main")
        self.assertIn("--deny-self-hosted-runners", argv)

    def test_the_cli_default_is_main(self):
        a = g1_provenance.parse_args(["--sbom", "s", "--repo", "o/r", "--signer-workflow", "w", "--sarif", "x", "--json", "y"])
        self.assertEqual(a.source_ref, "refs/heads/main")


class SigningJobRunsOnlyOnMain(unittest.TestCase):
    def test_the_workflow_passes_the_invariant(self):
        self.assertEqual(ci_invariants.nightly_full_wiring(yaml.safe_load(NIGHTLY.read_text(encoding="utf-8"))), [])

    def test_dropping_the_main_condition_is_caught(self):
        wf = yaml.safe_load(NIGHTLY.read_text(encoding="utf-8"))
        wf["jobs"]["g1-attest"]["if"] = "always()"
        self.assertTrue(any("#509" in p for p in ci_invariants.nightly_full_wiring(wf)))


if __name__ == "__main__":
    unittest.main()
