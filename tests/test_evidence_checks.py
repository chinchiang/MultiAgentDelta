"""發布證據、審查邊界及供應鏈的本機對照。"""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 40
NOW = "2027-01-02T01:00:00Z"
STAMP = "2027-01-02T00:00:00Z"


class Checks(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        sys.path.insert(0, str(ROOT / "scripts"))
        self.addCleanup(sys.path.remove, str(ROOT / "scripts"))

    def run_report(self, script, *args, code=0):
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(ROOT / "scripts" / (script + ".py")), *args],
                              cwd=self.base, capture_output=True, encoding="utf-8", timeout=30)
        self.assertTrue(proc.stdout, proc.stderr)
        self.assertEqual(proc.returncode, code, proc.stdout)
        return json.loads(proc.stdout)

    def put(self, path, data):
        p = self.base / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data), encoding="utf-8")
        return p

    def evidence(self):
        from gate_verdict import REQUIRED_CONTROLS
        rows = []
        for i, gate in enumerate(["G1", "G3", "G5", "sbom", "findings"]):
            data = dict(gate=gate, status="pass", mode="enforce", scope="full", commit=SHA,
                        started_at=STAMP, finished_at=STAMP, tools=[dict(name="sample", state="ran")],
                        findings_count=dict(blocking=0, advisory=0), coverage=[dict(control_id=c, state="pass") for c in REQUIRED_CONTROLS.get(gate, [])])
            if gate == "sbom":
                data = dict(bomFormat="CycloneDX", specVersion="1.5", components=[dict(name="sample", purl="pkg:pypi/sample@1")])
            if gate == "findings":
                data = dict(findings=[], commit=SHA)
            path = self.put("files/" + gate + ".json", data)
            rows.append(dict(kind=gate, workflow="sample", commit=SHA, created=STAMP, artifact_id=i+1,
                             sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        return rows

    def release(self, rows, code=2):
        trusted = self.put("expected", dict(commit=SHA, max_age_seconds=3600,
                                            workflows=dict.fromkeys(["G1", "G3", "G5", "sbom", "findings"], "sample")))
        return self.run_report("release_inputs", trusted, self.put("index", rows), self.base / "files",
                               "--at", NOW, code=code)

    def test_binding(self):
        rows = self.evidence()
        self.assertEqual(self.release(rows, 0)["checked"], 5)
        for key, value in [("commit", "b"*40), ("workflow", "other"), ("created", "2026-01-01T00:00:00Z"),
                           ("created", "2027-01-03T00:00:00Z"), ("sha256", "0"*64), ("artifact_id", 2)]:
            with self.subTest(key=key, value=value):
                changed = [dict(rows[0], **{key: value}), *rows[1:]]
                self.assertEqual(self.release(changed)["status"], "incomplete")
        self.release(rows[:-1])
        self.release(rows + [dict(rows[0], artifact_id=99)])

    def test_gate_inputs(self):
        rows = self.evidence()
        path = self.base / "files/G1.json"
        gate = json.loads(path.read_text(encoding="utf-8"))
        for edits in [dict(commit="c"*40), dict(gate="G5"), dict(status="pending"),
                      dict(status="incomplete", status_reason="缺件"), dict(mode="unknown"), dict(tools=[]),
                      dict(findings_count=dict(blocking=1, advisory=0)),
                      dict(finished_at="2025-01-01T00:00:00Z")]:
            self.put("files/G1.json", dict(gate, **edits))
            rows[0]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            self.release(rows)

    def test_auth_boundary(self):
        self.put(".claude/settings.json", {"permissions": {"allow": ["Bash(python3 scripts/sample.py)",
                      "Bash(python3 /tmp/sample.py)", "Bash(gh run watch *)"], "ask": []}})
        self.put("docs/threat-model.yaml", {"assets": [{"sensitivity": "public"}]})
        cfg = dict(providers={"local": dict(base_url="http://127.0.0.1:8000", enabled=True,
                   allowed_data_classes=["internal", "confidential"])},
                   rotation=dict(sensitive_data_providers=["local"]))
        self.put("config/providers.yaml", cfg)
        self.put("config/providers.local.yaml", {"providers": {"local": {"base_url": "https://127.0.0.1:8888/v1"}}})
        self.run_report("review_boundaries", self.base, self.base, "--reference-class", "internal", code=2)
        self.put("config/providers.local.yaml", {"providers": {"local": {"enabled": True}}})
        result = self.run_report("review_boundaries", self.base, self.base, "--reference-class", "internal", code=1)
        self.assertTrue(result["below_reference"])
        self.assertEqual(result["changed_endpoints"], 0)
        self.assertEqual(result["relative_scripts"], [1])
        self.assertEqual(result["temporary_paths"], [2])
        self.assertNotIn("127.0.0.1:8888", json.dumps(result))
        self.put("docs/threat-model.yaml", {"assets": [{"sensitivity": "pii"}]})
        self.put("config/providers.local.yaml", {"providers": {"local": {"base_url": "https://192.0.2.1"}}})
        self.run_report("review_boundaries", self.base, self.base, "--reference-class", "internal", code=2)

    def test_no_transfer(self):
        from unittest.mock import patch
        import review_provider
        import vibesec_provenance as provenance
        provider = dict(base_url="http://127.0.0.1:8000", enabled=True, family="sample", model="sample",
                        kind="openai_compatible", api_key_env="K", allowed_data_classes=["public"])
        self.put("config/providers.yaml", dict(providers=dict(sample=provider)))
        role = self.base / "config/harness/roles/test.md"
        role.parent.mkdir(parents=True)
        role.write_text("---\nprompt_version: test@2026-01-01.1\n---\n角色\n", encoding="utf-8")
        key = "unit-test-synthetic-pepper-value-123456"
        env = {provenance.PEPPER_ENV: key, "K": "fixture", "HOME": str(self.base)}
        with patch.object(review_provider, "_post") as send:
            for declared, requested in [("pii", "public"), ("public", "confidential"), ("public", "public")]:
                packet = provenance.seal(dict(data_class=declared, round=1), "review-packet", key.encode())
                result = review_provider.call("sample", "test", requested, packet, self.base, env)
                self.assertEqual(result["state"], "refused")
                self.assertIn("allowed", result["note"])
                send.assert_not_called()

    def test_supply(self):
        lock = "config/promptfoo/package-lock.json"
        def npm(entries):
            return dict(packages={"": dict(dependencies={"one": "1.0.0"}), **entries})
        one = {"node_modules/one": dict(version="1.0.0")}
        self.put("base/" + lock, npm({**one, "node_modules/two": dict(version="2.0.0")}))
        self.put("head/" + lock, npm(one))
        def bom(version):
            return dict(bomFormat="CycloneDX", components=[dict(name="same", version=version, type="library")])
        old, new = self.put("old", bom("1")), self.put("new", bom("2"))
        args = [self.base / "base", self.base / "head", "--sbom", old, new, "--npm-only"]
        result = self.run_report("supply_changes", *args, code=1)
        self.assertEqual(result["npm_removed"], ["node_modules/two"])
        self.assertEqual(len(result["sbom_added"]), 1)
        self.assertEqual(len(result["sbom_removed"]), 1)
        self.put("head/" + lock, dict(packages=one))
        self.run_report("supply_changes", *args, code=2)

    def test_subagent_scope(self):
        import review_packet
        repo = self.base
        def git(*args):
            subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=test@example.invalid", *args],
                           cwd=repo, check=True, timeout=15, capture_output=True)
        self.put("app/source.py", "visible")
        self.put("unrelated.txt", "unrelated-fixture")
        self.put("docs/threat-model.yaml", dict(reference="app/source.py:1"))
        git("init", "-q")
        git("add", "-A")
        git("commit", "-qm", "fixture")
        self.put("app/source.py", "uncommitted-fixture")
        packet = review_packet.build(dict(data_class="internal"), repo, scan=lambda _: [], pepper=bytes(32))
        rendered = json.dumps(packet)
        self.assertIn("visible", rendered)
        self.assertNotIn("unrelated-fixture", rendered)
        self.assertNotIn("uncommitted-fixture", rendered)

    def test_review_evidence(self):
        import review_boundaries
        opinion_gaps = review_boundaries.opinion_gaps
        row = dict(finding_id="example", provider="model", counted=True, raw_ref="one", round=1)
        local = dict(row, provider="claude-code-subagent", raw_ref=None)
        gaps = opinion_gaps([row, row, local, dict(row, counted=False), dict(row, finding_id="other")])
        self.assertEqual(gaps, dict(exempt=1, rejected=1, repeated=1, distinct=2))

    def test_python_hashes(self):
        from supply_changes import python_locks
        for group in ("ci", "evals", "garak"):
            for suffix, text in [("in", "sample==1\n"), ("txt", "sample==1 --hash=sha256:" + "a"*64 + "\n")]:
                (self.base / f"requirements-{group}.{suffix}").write_text(text, encoding="utf-8")
        self.assertEqual(len(python_locks(self.base)), 3)
        (self.base / "requirements-ci.txt").write_text("sample==1\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            python_locks(self.base)

    def test_missing_classification(self):
        self.put(".claude/settings.json", {"permissions": {"allow": []}})
        self.put("config/providers.yaml", {"providers": {}})
        self.run_report("review_boundaries", self.base, self.base, "--reference-class", "internal", code=2)

    def test_failure_is_not_success(self):
        rows = self.evidence()
        path = self.base / "files/G3.json"
        gate = json.loads(path.read_text(encoding="utf-8"))
        self.put("files/G3.json", dict(gate, status="fail"))
        rows[1]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(self.release(rows, 1)["gate_states"]["G3"], "fail")
        path.unlink()
        path.symlink_to(self.base / "files/G1.json")
        self.release(rows)

    def test_duplicate_keys(self):
        from release_inputs import read
        with self.assertRaises(ValueError):
            read(b'{"id":1,"id":2}')

    def test_contradictions(self):
        for kind, edits in [
                ("G1", dict(coverage=[])),
                ("G3", dict(coverage=[dict(control_id="test", state="pending")])),
                ("G5", dict(status="not_applicable", status_reason="測試", tools=[dict(name="x", state="timeout")])),
                ("G5", dict(status="not_applicable", status_reason="測試", findings_count=dict(blocking=1, advisory=0))),
                ("findings", dict(commit="b"*40)), ("findings", dict(commit=None))]:
            with self.subTest(kind=kind, fields=list(edits)):
                rows = self.evidence()
                path = self.base / f"files/{kind}.json"
                doc = json.loads(path.read_text(encoding="utf-8"))
                self.put(f"files/{kind}.json", dict(doc, **edits))
                row = next(r for r in rows if r["kind"] == kind)
                row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                self.release(rows)

    def test_ambiguous_class(self):
        self.put(".claude/settings.json", {"permissions": {"allow": []}})
        self.put("config/providers.yaml", {"providers": {}})
        path = self.put("docs/threat-model.yaml", {})
        path.write_text("assets:\n  - sensitivity: confidential\n    sensitivity: public\n", encoding="utf-8")
        self.run_report("review_boundaries", self.base, self.base, "--reference-class", "public", code=2)

    def test_bom_and_hash_change(self):
        lock = self.put("config/promptfoo/package-lock.json", dict(packages={
            "": dict(dependencies=dict(one="1.0.0")), "node_modules/one": dict(version="1.0.0")}))
        lock.write_text(lock.read_text(encoding="utf-8"), encoding="utf-16")
        self.run_report("supply_changes", self.base, self.base, "--npm-only")
        from supply_changes import compare
        for folder, char in [("old", "a"), ("new", "b")]:
            dest = self.base / folder
            dest.mkdir()
            self.put(folder + "/config/promptfoo/package-lock.json", json.loads(lock.read_text(encoding="utf-16")))
            for group in ("ci", "evals", "garak"):
                (dest / f"requirements-{group}.in").write_text("sample==1\n", encoding="utf-8")
                (dest / f"requirements-{group}.txt").write_text("sample==1 --hash=sha256:" + char*64 + "\n",
                                                               encoding="utf-8")
        delta = compare(self.base / "old", self.base / "new", None, False)
        self.assertEqual(delta.get("hash_changes", {}).get("ci/sample"), dict(added=["b"*64], removed=["a"*64]))

    def test_unmapped_asset_keeps_command_inventory(self):
        self.put(".claude/settings.json", {"permissions": {"allow": ["Bash(python3 scripts/tool.py)"]}})
        self.put("config/providers.yaml", {"providers": {}})
        self.put("docs/threat-model.yaml", {"assets": [{"sensitivity": "secret"}]})
        r = self.run_report("review_boundaries", self.base, self.base, "--reference-class", "internal", code=2)
        self.assertEqual(r.get("relative_scripts"), [1])
        self.assertIsNone(r.get("project_class"))

    def test_selftests(self):
        for script in ["review_boundaries", "release_inputs", "supply_changes"]:
            self.assertEqual(self.run_report(script, "selftest").get("selftest"), "ok")

    def test_incomplete_failure(self):
        for change in (dict(coverage=[]), dict(tools=[]), dict(tools=[dict(name="sample", state="timeout")])):
            with self.subTest(change):
                rows = self.evidence()
                path = self.base / "files/G1.json"
                gate = json.loads(path.read_text(encoding="utf-8"))
                self.put("files/G1.json", dict(gate, status="fail", **change))
                rows[0]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                self.release(rows)

    def test_npm_root_sections(self):
        lock = "config/promptfoo/package-lock.json"
        packages = {"": dict(dependencies={"one": "1.0.0"}), "node_modules/one": dict(version="1.0.0"),
                    "node_modules/two": dict(version="2.0.0")}
        self.put("base/" + lock, dict(packages=packages))
        packages[""]["devDependencies"] = {"two": "2.0.0"}
        self.put("head/" + lock, dict(packages=packages))
        args = [self.base / "base", self.base / "head", "--npm-only"]
        self.assertEqual(self.run_report("supply_changes", *args, code=1)["npm_direct_changed"], ["node_modules/two"])
        self.put("base/" + lock, dict(packages=packages))
        packages[""]["optionalDependencies"] = packages[""].pop("devDependencies")
        self.put("head/" + lock, dict(packages=packages))
        self.assertEqual(self.run_report("supply_changes", *args, code=1)["npm_changed"], ["node_modules/two"])

    def test_class_comparison(self):
        self.put("trusted/docs/threat-model.yaml", dict(assets=[dict(sensitivity="internal")]))
        self.put("target/docs/threat-model.yaml", dict(assets=[dict(sensitivity="public")]))
        self.put("trusted/.claude/settings.json", dict(permissions=dict(allow=[])))
        self.put("trusted/config/providers.yaml", dict(providers={}, rotation={}))
        args = ("classes", self.base / "trusted", self.base / "target")
        self.assertTrue(self.run_report("evidence_rehearsal", *args, code=1)["below_reference"])
        self.put("target/docs/threat-model.yaml", dict(assets=[dict(sensitivity="pii")]))
        self.assertTrue(self.run_report("evidence_rehearsal", *args, code=1)["class_changed"])
        self.put("trusted/docs/threat-model.yaml", dict(assets=[dict(sensitivity="secret")]))
        self.assertEqual(self.run_report("evidence_rehearsal", *args, code=2)["status"], "incomplete")

    def test_parser_pair(self):
        def sample(errors, times):
            return dict(version="1", errors=errors, results=[], time=dict(rules=["a", "b"], targets=[
                dict(path="sample.yaml", match_times=times)]))
        old = self.put("old", sample([dict(path="sample.yaml", type="Other syntax error")], [0, 0]))
        new = self.put("new", sample([], [0, 1]))
        args = ("parser", old, new)
        data = self.run_report("evidence_rehearsal", *args, code=2)
        self.assertEqual(data["diagnostic_nonzero"], 1)
        self.assertEqual(data["status"], "incomplete")
        for change in ("version", "paths"):
            with self.subTest(change=change):
                altered = sample([], [0, 1])
                if change == "version":
                    altered["version"] = "2"
                else:
                    altered["time"]["targets"].append(dict(path="other.yaml", match_times=[0, 1]))
                self.put("new", altered)
                self.assertNotIn("diagnostic_nonzero", self.run_report("evidence_rehearsal", *args, code=2))
        self.put("new", sample([], [0]))
        self.assertNotIn("diagnostic_nonzero", self.run_report("evidence_rehearsal", *args, code=2))

    def test_archives(self):
        import os
        import zipfile
        from unittest.mock import patch
        env = dict(PATH=os.environ["PATH"], HOME=str(self.base), GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_TEMPLATE_DIR=str(self.base / "empty"))
        (self.base / "empty").mkdir()
        self.enterContext(patch.dict(os.environ, env, clear=True))
        rows = self.evidence()
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.base), *args], encoding="utf-8").strip()
        git("init", "-q")
        (self.base / "requirements.txt").write_text("sample==1\n", encoding="utf-8")
        git("add", "requirements.txt")
        git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
        sha = git("rev-parse", "HEAD")
        expected = dict(commit=sha, max_age_seconds=3600, repository="sample/project",
                        workflows={r["kind"]: "sample" for r in rows})
        for row in rows:
            kind = row["kind"]
            path = self.base / "files" / (kind + ".json")
            raw = path.read_bytes().replace(SHA.encode(), sha.encode())
            path.write_bytes(raw)
            archive = path.with_suffix(".zip")
            with zipfile.ZipFile(archive, "w") as f:
                f.writestr(path.name, raw)
            row.update(commit=sha, sha256=hashlib.sha256(raw).hexdigest(), run_id=1)
            row["source"] = dict(id=row["artifact_id"], expired=False, digest="sha256:" + hashlib.sha256(
                archive.read_bytes()).hexdigest(), created_at=STAMP, expires_at="2027-01-03T00:00:00Z",
                workflow_run=dict(id=1, head_sha=sha))
            row["run"] = dict(id=1, path="sample", repository=dict(full_name="sample/project"),
                              status="completed", conclusion="success", head_sha=sha)
        def run(code):
            return self.run_report("evidence_rehearsal", "release", self.put("expected", expected),
                                   self.put("index", rows), self.base / "files", self.base, "--at", NOW, code=code)
        self.assertEqual(run(0)["locks"], 1)
        for obj, key, value in [(rows[0]["source"], "expired", True), (rows[0]["source"], "digest", "0"*64),
                                (rows[0]["run"], "path", "other"), (rows[0]["run"], "head_sha", "0"*40),
                                (rows[0]["run"], "id", 2), (rows[0]["source"], "expires_at", NOW)]:
            with self.subTest(key=key):
                original = obj[key]
                obj[key] = value
                run(2)
                obj[key] = original
        with self.subTest("同次執行的路徑衝突"):
            expected["workflows"]["G3"] = rows[1]["workflow"] = rows[1]["run"]["path"] = "other"
            run(2)
        expected["workflows"]["G3"] = rows[1]["workflow"] = rows[1]["run"]["path"] = "sample"
        with self.subTest("清單缺鎖定版本"):
            path = self.base / "files/sbom.json"
            orig = path.read_bytes()
            for raw, code in ((orig.replace(b"sample@1", b"other@1"), 2), (orig, 0)):
                path.write_bytes(raw)
                with zipfile.ZipFile(path.with_suffix(".zip"), "w") as f:
                    f.writestr(path.name, raw)
                rows[3]["sha256"] = hashlib.sha256(raw).hexdigest()
                rows[3]["source"]["digest"] = hashlib.sha256(path.with_suffix(".zip").read_bytes()).hexdigest()
                run(code)
        with self.subTest("額外成員"):
            with zipfile.ZipFile(self.base / "files/G1.zip", "a") as f:
                f.writestr("extra", b"{}")
            rows[0]["source"]["digest"] = hashlib.sha256((self.base / "files/G1.zip").read_bytes()).hexdigest()
            run(2)
        with zipfile.ZipFile(self.base / "files/G1.zip", "w") as f:
            f.writestr("G1.json", b"{}")
        rows[0]["source"]["digest"] = hashlib.sha256((self.base / "files/G1.zip").read_bytes()).hexdigest()
        run(2)
