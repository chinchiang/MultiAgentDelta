"""以合成證據回歸執行期隔離、相依及審查邊界報告。"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(unittest.mock.patch.object(sys, "path", [str(SCRIPTS)] + sys.path))

    def put(self, name, obj):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj), encoding="utf-8")
        return path

    def report(self, command, *args, code=0):
        file = SCRIPTS / (command + ".py")
        self.assertTrue(file.is_file())
        result = subprocess.run([sys.executable, "-X", "utf8", "-I", str(file), *args], cwd=self.root, timeout=30,
                                capture_output=True, encoding="utf-8")
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn("private-marker", result.stdout)
        return json.loads(result.stdout)

    def test_runtime(self):
        image = "sha256:" + "1" * 64
        mounts = [{"Type": "volume", "Name": "sample_" + name, "Destination": dest}
                  for name, dest in (("work", "/work"), ("scratch", "/work/scratch"),
                                     ("claude-home", "/home/agent/.claude"))]
        good = dict(image=image, uid=1000, cap_eff="0000000000000000", no_new_privs=1,
                    docker_socket=False, mounts=mounts, privileged=False, cap_add=[], cap_drop=["ALL"])
        def run(row, code):
            return self.report("isolation_check", self.put("runtime", row), image, "sample", code=code)
        self.assertEqual(run(good, 0)["volumes"], 3)
        for key, value in (("uid", 0), ("image", "private-marker"), ("cap_eff", "0000000000000001"),
                           ("no_new_privs", 0), ("privileged", True), ("docker_socket", True),
                           ("cap_add", ["ALL"]), ("cap_drop", []), ("mounts", mounts[:2]),
                           ("mounts", mounts + [mounts[0]]), ("mounts", [dict(mounts[0], Type="bind"), *mounts[1:]]),
                           ("mounts", [dict(mounts[0], Name="private-marker"), *mounts[1:]])):
            with self.subTest(key=key):
                self.assertEqual(run(dict(good, **{key: value}), 2)["status"], "incomplete")
        run({}, 2)

    def test_dependencies(self):
        lock = "config/promptfoo/package-lock.json"
        self.put(lock, dict(lockfileVersion=3, packages={"": dict(dependencies=dict(sample="1.0.0")),
                                                        "node_modules/sample": dict(version="1.0.0")}))
        data = dict(manifest=lock, name="sample", advisory="fixture", severity="medium", fixed=None)
        bom = dict(bomFormat="CycloneDX", specVersion="1.5", components=[dict(purl="pkg:npm/sample@1.0.0")])
        def run(row, sbom, code):
            return self.report("dependency_inventory", self.root, lock, "--alerts", self.put("alerts", [row]),
                               "--sbom", self.put("bom", sbom), code=code)
        self.assertEqual(run(data, bom, 0)["alerts"][0]["versions"], ["1.0.0"])
        run(dict(data, name="private-marker"), bom, 2)
        run(data, dict(bom, components=[dict(purl="pkg:npm/sample@2.0.0")]), 2)

    def test_routes(self):
        self.put("docs/threat-model.yaml", dict(assets=[dict(sensitivity="public")]))
        self.put(".claude/settings.json", dict(permissions=dict(allow=[])))
        self.put("config/providers.yaml", dict(providers=dict(local=dict(enabled=True, kind="sample",
                 base_url="http://127.0.0.1", allowed_data_classes=["public","internal"])),
                 rotation=dict(sensitive_data_providers=["local"])))
        self.put("config/providers.local.yaml", dict(providers=dict(local=dict(enabled=False))))
        out = self.report("review_boundaries", self.root, self.root, "--reference-class", "public", code=1)
        self.assertEqual(out["route_changes"], {"public": 1, "internal": 1, "confidential": 0, "pii": 0})

    def test_independence(self):
        import review_boundaries as b
        self.assertTrue(hasattr(b, "family_gaps"))
        row = dict(provider="p", family="f", counted=True, raw_ref="a", finding_id="fixture", round=1)
        self.assertEqual(b.family_gaps([row, dict(row, provider="q", raw_ref="b")]), 1)
        self.assertEqual(b.family_gaps([row, dict(row, family="g", provider="q", raw_ref="b")]), 0)
        for change in (dict(provider="p"), dict(counted=False), dict(round=2), dict(finding_id="other"), dict(raw_ref="a")):
            self.assertGreater(b.family_gaps([row, {**row, "provider": "q", "family": "g", "raw_ref": "b", **change}]), 0)

    def test_bad_archive(self):
        import evidence_rehearsal as rehearsal
        import lzma
        from unittest.mock import patch
        path = self.put("sample", {})
        with patch.object(sys, "argv", ["test", "release", str(path), str(path), str(self.root), str(self.root)]), \
             patch.object(rehearsal, "rehearse", side_effect=lzma.LZMAError("private-marker")):
            try:
                self.assertEqual(rehearsal.main(), 2)
            except lzma.LZMAError:
                self.fail("損毀壓縮成員未回報 incomplete")
