"""唯讀資安報告的命令列契約。"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


class Reports(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(SCRIPTS))
        self.addCleanup(sys.path.remove, str(SCRIPTS))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def report(self, script, *args, rc=0):
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(SCRIPTS / (script + ".py")), *args],
                              cwd=self.root, capture_output=True, text=True, encoding="utf-8", timeout=40)
        self.assertEqual(proc.returncode, rc, proc.stderr)
        self.assertTrue(proc.stdout, proc.stderr)
        return json.loads(proc.stdout)

    def test_cooldown(self):
        source = self.put("dates.json", [{"name": "sample", "version": "1", "published": "2026-12-18T17:26:21.695Z"}])
        from cooldown_report import report
        from report_io import InvalidReport

        def check(now):
            return report(source, now, 14)["items"][0]
        self.assertFalse(check("2027-01-02T01:26:21+08:00")["elapsed"])
        self.assertTrue(check("2027-01-02T01:26:22+08:00")["elapsed"])
        with self.assertRaises(InvalidReport):
            check("2027-01-01")
        with self.assertRaises(InvalidReport):
            check("2026-01-01T00:00:00Z")

    def test_delta(self):
        one = dict(manifest="a.txt", name="x", advisory="test", severity="high")
        two = dict(one, manifest="b.txt")
        old = self.put("old", [one, two])
        new = self.put("new", [dict(two, severity="critical")])
        r = self.report("security_delta", old, new, rc=1)
        self.assertEqual(len(r["removed"]), 1)
        self.assertEqual(r["removed"][0]["manifest"], "a.txt")
        self.assertEqual(len(r["changed"]), 1)
        self.assertFalse(r["added"])
        self.report("security_delta", old, self.put("dup", [two, two]), rc=2)
        self.report("security_delta", old, self.root / "absent", rc=2)

    def test_inventory(self):
        self.put("requirements-ci.in", "A_name==1\n")
        lock = self.put("requirements-ci.txt", "a-name==1\nother==2\n")
        result = self.report("dependency_inventory", self.root, lock.name)
        self.assertEqual([x["direct"] for x in result["items"]], [True, False])
        self.report("dependency_inventory", self.root, "absent", rc=2)
        self.report("dependency_inventory", self.root, "../unknown", rc=2)
        self.put(lock.name, "package>=1\n")
        self.report("dependency_inventory", self.root, lock.name, rc=2)

    def test_eval(self):
        case = dict(id="test", gate="G3", rule_id="sample", should_flag=True, runner="fixture",
                    hits=[], outcome="FN")
        main = self.put("main", {"cases": [case]})
        self.report("eval_delta", main, main, rc=2)
        from eval_delta import compare
        from report_io import InvalidReport
        trusted = {"test": dict(gate="G3", expected=dict(rule_id="sample", should_flag=True))}
        def check(**edits):
            return compare(main, self.put("new", {"cases": [dict(case, **edits)]}), trusted)
        self.assertEqual(check(outcome="TP", hits=["sample"])["changes"][0]["kind"], "improvement")
        self.assertEqual(check(outcome="incomplete")["changes"][0]["kind"], "coverage_lost")
        with self.assertRaises(InvalidReport):
            check(outcome="TP")
        with self.assertRaises(InvalidReport):
            check(should_flag=False, outcome="TN")

    def test_other_outcomes(self):
        from eval_delta import classify
        for a, b, kind in [("FP", "TN", "improvement"), ("TP", "FN", "regression"),
                           ("TN", "FP", "regression"), ("untested", "TN", "coverage_restored"),
                           ("STATUS_OK", "STATUS_WRONG", "status_changed")]:
            self.assertEqual(classify(a, b), kind)

    def test_partial_input(self):
        from eval_delta import compare
        from report_io import InvalidReport
        case = dict(id="a", gate="G3", rule_id="sample", should_flag=False, runner="fixture",
                    hits=[], outcome="TN")
        trusted = dict.fromkeys(["a", "b"], dict(gate="G3", expected=dict(rule_id="sample", should_flag=False)))
        main = self.put("main", {"cases": [case, dict(case, id="b")]})
        reduced = self.put("branch", {"cases": [case, dict(case, id="new")]})
        result = compare(main, reduced, trusted)
        self.assertEqual(result.get("status"), "incomplete")
        self.assertEqual(result["unverified_additions"], 1)
        with self.assertRaises(InvalidReport):
            compare(main, self.put("dup", {"cases": [case, case]}), trusted)

    def test_lock_drift(self):
        self.put("requirements-ci.in", "sample==1\n")
        self.put("requirements-ci.txt", "sample==2\n")
        self.report("dependency_inventory", self.root, "requirements-ci.txt", rc=2)
        self.put("examples/vulnapp/pyproject.toml", '[project]\ndependencies = ["sample"]\n')
        path = "examples/vulnapp/uv.lock"
        self.put(path, '[[package]]\nname="other"\nversion="1"\nsource={registry="https://pypi.org/simple"}\n')
        self.report("dependency_inventory", self.root, path, rc=2)

    def test_uv_version(self):
        self.put("examples/vulnapp/pyproject.toml", '[project]\ndependencies = ["sample==2"]\n')
        path = "examples/vulnapp/uv.lock"
        self.put(path, '[[package]]\nname="sample"\nversion="1"\nsource={registry="https://pypi.org/simple"}\n')
        self.report("dependency_inventory", self.root, path, rc=2)

    def test_npm(self):
        path = "config/promptfoo/package-lock.json"
        root = {"dependencies": {"sample": "1.0.0"}}
        other = {"node_modules/other": {"version": "2.0.0"}}
        def check(entries, rc):
            self.put(path, {"lockfileVersion": 3, "packages": entries})
            return self.report("dependency_inventory", self.root, path, rc=rc)
        check(other, 2)
        check(dict(other, **{"": root}), 2)
        entries = {"": root, "node_modules/sample": {"version": "2.0.0"}}
        check(entries, 2)
        entries["node_modules/sample"]["version"] = "1.0.0"
        self.assertTrue(check(entries, 0)["items"][0]["direct"])
        self.put(path, "\ufeff" + json.dumps({"lockfileVersion": 3, "packages": entries}))
        self.assertTrue(self.report("dependency_inventory", self.root, path)["items"][0]["direct"])

    def test_selftests(self):
        for name in ("cooldown_report", "dependency_inventory", "eval_delta", "security_delta"):
            with self.subTest(name):
                self.assertEqual(self.report(name, "selftest"), {"selftest": "ok"})

    def test_uv_bom(self):
        self.put("examples/vulnapp/pyproject.toml", '\ufeff[project]\ndependencies = ["sample==1"]\n')
        path = "examples/vulnapp/uv.lock"
        self.put(path, '[[package]]\nname="sample"\nversion="1"\nsource={registry="https://pypi.org/simple"}\n')
        self.assertTrue(self.report("dependency_inventory", self.root, path)["items"][0]["direct"])
