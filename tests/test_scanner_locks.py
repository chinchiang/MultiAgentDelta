"""檢查實際執行點、工具鎖與公告合併。"""
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g1_advisories as adv
import g1_kev
import install_scanners as install


class ScannerLocks(unittest.TestCase):
    def test_verified_before_unpacking(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                install.urllib.request, "urlopen", return_value=io.BytesIO(b"invalid")):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                install.install("syft", ["1.0.0", "a"*64], Path(tmp))
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_runtime_matches_lock(self):
        lock = json.loads((ROOT / "config/scanners.lock.json").read_text())
        self.assertEqual(set(lock["archives"]), set(install.ARCHIVES))
        for version, digest in lock["archives"].values():
            self.assertRegex(version, r"^\d+\.\d+\.\d+$")
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        hooks = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text())["repos"]
        self.assertEqual({h["repo"].removeprefix("https://github.com/"): h["rev"]
                          for h in hooks if h["repo"] != "local"}, lock["hooks"])
        for rev in lock["hooks"].values():
            self.assertRegex(rev, "^[0-9a-f]{40}$")
        images = lock["images"]
        for image in images.values():
            self.assertRegex(image, "@sha256:[0-9a-f]{64}$")
        workflows = {f.stem: yaml.safe_load(f.read_text())["jobs"]
                     for f in (ROOT / ".github/workflows").glob("*.yml")}
        for jobs in workflows.values():
            for job in jobs.values():
                self.assertNotEqual(job.get("runs-on"), "ubuntu-latest")
        for workflow, sast, supply, prefix in [
            ("pr-gates", "g3-sast-iac", "g1-supply-chain", "_trusted/"),
            ("nightly-full", "semgrep-full", "g1-full", ""),
        ]:
            jobs = workflows[workflow]
            self.assertEqual(jobs[sast]["container"]["image"], images["semgrep"])
            commands = [step.get("run", "") for step in jobs[supply]["steps"]]
            self.assertIn(f"python3 -I {prefix}scripts/install_scanners.py", commands)
            self.assertTrue(any(f"{prefix}scripts/g1_kev.py --trivy " in c and "--sbom " in c for c in commands))
        iac = workflows["pr-gates"]["g3-iac"]["steps"]
        self.assertTrue(any("--entrypoint checkov " + images["checkov"] in s.get("run", "") for s in iac))
        self.assertEqual([s["with"]["docker_name"] for j in workflows["staging-blackbox"].values()
                          for s in j["steps"] if s.get("uses", "").startswith("zaproxy/")], [images["zap"]]*2)
        self.assertIn(images["zap"], (ROOT / "scripts/run_evals.py").read_text())
        for name in ("semgrep", "checkov"):
            self.assertIn(name + "==" + lock["versions"][name] + " ", (ROOT / "requirements-evals.txt").read_text())
        self.assertIn('"hatchling==' + lock["versions"]["hatchling"] + '"',
                      (ROOT / "examples/vulnapp/pyproject.toml").read_text())
        for name in ("pr-gates", "nightly-full"):
            versions = re.findall(r'GITLEAKS_VERSION: "([^"]+)"', (ROOT / f".github/workflows/{name}.yml").read_text())
            self.assertEqual(set(versions), {lock["versions"]["gitleaks"]})
            pins = re.findall(r"GITLEAKS_SHA256: ([a-f0-9]+)", (ROOT / f".github/workflows/{name}.yml").read_text())
            self.assertEqual(set(pins), {lock["gitleaks_sha256"]})


class AdvisoryReview(unittest.TestCase):
    def test_alias_keeps_kev_and_distinct_ecosystems(self):
        def row(source, vid, aliases, kind="npm"):
            return adv.match(source, "example", "1", kind, [source], vid, aliases, [])
        merged = list(adv.combine([row("Grype", "A", ["B"]), row("Trivy", "C", []),
                                   row("PyPI", "B", ["C"]), row("Grype", "A", [], "python")]))
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["sources"], ["Grype", "PyPI", "Trivy"])
        self.assertEqual(len(g1_kev.find_vulns({"matches": merged}, {})), 2)

    def test_malformed_results_are_incomplete(self):
        for report in ({}, {"SchemaVersion": 2, "Results": []},
                       {"SchemaVersion": 2, "Results": [{"Class": "secret"}]},
                       {"SchemaVersion": 2, "Results": [{"Class": "lang-pkgs", "Vulnerabilities": {}}]}):
            with self.assertRaises(ValueError):
                list(adv.trivy_matches(report))
        with self.assertRaises(KeyError):
            list(adv.combine([{}]))

    def test_tracking_requires_exact_version(self):
        data = {"components": [{"purl": "pkg:pypi/demo@2"}]}
        review = {"packages": {"demo": ["1", "待複查"]}}
        self.assertEqual(list(adv.tracked_matches(data, review, lambda *_: self.fail())), [])


class BuildLocks(unittest.TestCase):
    def test_build_dependencies(self):
        build = (ROOT / "requirements-garak-build.txt").read_text()
        full = (ROOT / "requirements-garak.txt").read_text()
        for name in ("pip", "packaging", "setuptools"):
            pin = re.search(r"^" + name + r"==.*(?:\n    --hash=.*)+", build, re.M).group()
            self.assertIn(pin, full)
        staging = (ROOT / ".github/workflows/staging-blackbox.yml").read_text()
        self.assertLess(staging.index("_trusted/requirements-garak-build.txt"), staging.index("--no-build-isolation"))
        self.assertIn("--only-binary=:all: --no-binary=ecoji,langdetect --require-hashes", staging)
        self.assertIn("--only-binary=:all: --require-hashes", (ROOT / ".github/actions/vibesec-pip-install/action.yml").read_text())


class CombinedScan(unittest.TestCase):
    def test_trivy_kev_and_missing_input(self):
        from datetime import datetime, timedelta, timezone
        with tempfile.TemporaryDirectory() as tmp:
            g, t, k, b = (Path(tmp) / f for f in ("grype", "trivy", "kev", "sbom"))
            g.write_text('{"matches":[]}')
            b.write_text('{"components":[{"purl":"pkg:npm/example@1"}]}')
            released = datetime.now(timezone.utc) - timedelta(days=1)
            k.write_text(json.dumps({"dateReleased": released.isoformat(),
                                     "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}))
            self.assertEqual(g1_kev.run(g, k, t, b)[0]["status"], "incomplete")
            t.write_text(json.dumps({"SchemaVersion": 2, "Results": [
                {"Class": "lang-pkgs", "Type": "jar", "Target": "pom.xml", "Vulnerabilities": [
                    {"PkgName": "log4j-core", "InstalledVersion": "2.14.1", "VulnerabilityID": "CVE-2021-44228"}]}]}))
            summary, hits = g1_kev.run(g, k, t, b)
            self.assertEqual(summary["status"], "fail")
            self.assertEqual(hits[0]["sources"], ["Trivy"])
            self.assertEqual(summary["vulnerable"], [])
            g.write_text('{"matches":[{}]}')
            self.assertEqual(g1_kev.run(g, k, t, b)[0]["status"], "incomplete")
