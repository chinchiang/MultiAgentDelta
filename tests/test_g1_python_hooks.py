"""G1 發行檔、安裝腳本與可達性證據的邊界。"""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g1_python_hooks as hooks
import g1_screen as screen
import g1_advisories as adv


def wheel(extra):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("demo-1.dist-info/WHEEL", "Wheel-Version: 1.0")
        for name, body in extra.items():
            z.writestr(name, body)
    return buf.getvalue()


def metadata(data):
    digest = hashlib.sha256(data).hexdigest()
    return {"info": {"name": "demo", "version": "1"}, "urls": [
        {"filename": "demo-1-py3-none-any.whl", "size": len(data), "digests": {"sha256": digest}}]}, {digest}


class PythonHooks(unittest.TestCase):
    def test_wheel_paths(self):
        paths = {"demo.data/purelib/a.pth": "import demo", "sitecustomize.py": "pass",
                 "usercustomize/__init__.py": "pass"}
        self.assertEqual(hooks.inspect_archive(wheel({**paths, "demo/data.txt": "data"}), True), paths)
        with self.assertRaises(ValueError):
            hooks.inspect_archive(wheel({"../unsafe": ""}), True)

    def test_sdist_read_only(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for filename in ("setup.py", "setup.cfg", "pyproject.toml"):
                data = b"raise AssertionError"
                row = tarfile.TarInfo("demo-1/" + filename)
                row.size = len(data)
                t.addfile(row, io.BytesIO(data))
        self.assertEqual(len(hooks.inspect_archive(buf.getvalue(), False)), 3)

    def test_hash_before_inspection(self):
        data = wheel({})
        meta, hashes = metadata(data)
        with patch.object(hooks, "inspect_archive") as inspect:
            with self.assertRaises(ValueError):
                hooks.audit("demo", "1", hashes, lambda _: b"x" * len(data), meta)
            inspect.assert_not_called()

    def test_missing_wheel_and_untrusted_source(self):
        with self.assertRaises(ValueError):
            hooks.download({"url": "https://example.invalid/d.whl", "size": 12})
        data = wheel({})
        meta, hashes = metadata(data)
        meta["urls"][0]["filename"] = "demo-1-cp27-cp27m-win32.whl"
        with self.assertRaises(ValueError):
            hooks.audit("demo", "1", hashes, lambda _: self.fail(), meta)

    def test_lock_binding(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "requirements.txt"
            digest = "a"*64
            f.write_text("demo==1 --hash=sha256:" + digest + "\n")
            self.assertEqual(hooks.pins(f, "demo", "1"), {digest})
            for key in (("demo", "2"), ("other", "1")):
                with self.assertRaises(ValueError):
                    hooks.pins(f, *key)

    def test_policy_and_coverage(self):
        class Policy:
            def cap(self, rule, tier):
                return tier
        class Env:
            config_dir = ROOT / "config/slopsquat"
            policy = Policy()
        found = screen._install_hook_finding(Env(), "demo", "pypi", "1",
                                              {"setup.py": "urllib.request os.environ"})
        startup = screen._install_hook_finding(Env(), "demo", "pypi", "1",
                                               {"demo.whl/demo.pth": "import demo"})
        self.assertEqual(startup["policy_tier"], "advisory")
        self.assertEqual(found["policy_tier"], "blocking")
        self.assertEqual(screen.gate_coverage([found], ())[2]["state"], "fail")
        self.assertEqual(screen.gate_coverage([], (), hook_errors=["未核實"])[2]["state"], "untested")


class Reachability(unittest.TestCase):
    def test_scope_version_and_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input"
            path.write_bytes(b"a")
            review = {"inputs": {"input": hashlib.sha256(b"a").hexdigest()}, "scope": "demo",
                      "assessments": {"A": {"package": "demo", "version": "1", "reachability": "conditional"}}}
            def check(version, expired=False):
                m = adv.match("PyPI", "demo", version, "python", [], "B", ["A"], [])
                m["review"] = {"overdue": expired}
                adv.attach_assessments([m], review, Path(d))
                return "assessment" in m["review"]
            self.assertTrue(check("1"))
            self.assertFalse(check("2"))
            self.assertFalse(check("1", True))
            path.write_bytes(b"b")
            self.assertFalse(check("1"))

    def test_review_inputs_and_evidence(self):
        review = json.loads((ROOT / "config/dependency-review.json").read_text())
        for row in review["assessments"].values():
            self.assertEqual(row["version"], review["packages"][row["package"]][0])
            self.assertTrue(row["evidence"] and row["rationale"])
