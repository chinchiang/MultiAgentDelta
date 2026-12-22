"""G1 SBOM 核對（scripts/g1_sbom.py）：requirements 的 -r 包含邊界契約（#270）。"""
import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import g1_sbom  # noqa: E402
from gitrepo import TempRepo, isolated_git_environment  # noqa: E402
from vibesec_policy import Policy, temp_policy_root  # noqa: E402


def _bom(*purls: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": p, "version": "x", "purl": p} for p in purls],
    }


def _fake_syft(doc: dict):
    return lambda tree, out, binary: json.loads(json.dumps(doc))


def _write_syft_script(path: pathlib.Path, doc: dict) -> pathlib.Path:
    payload = json.dumps(doc)
    path.write_text(
        "#!/bin/sh\n"
        'for a; do case $a in cyclonedx-json=*) printf \'%s\' \'' + payload + '\' > "${a#cyclonedx-json=}";; esac; done\n',
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def _base_gate() -> dict:
    return {
        "gate": "G1",
        "status": "pass",
        "status_reason": None,
        "mode": "shadow",
        "risk_tier": "L3",
        "scope": "full",
        "diff_base": None,
        "commit": None,
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:00Z",
        "tools": [],
        "findings_count": {"blocking": 0, "advisory": 0},
        "coverage": [{"control_id": g1_sbom.CONTROL, "state": "pending", "reason": None}],
    }


class SbomIncludeBoundaryTests(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)

    def _run_main(self, repo_dir: pathlib.Path, work_dir: pathlib.Path, policy_root: pathlib.Path, sbom_doc: dict):
        syft = _write_syft_script(work_dir / "syft", sbom_doc)
        json_path = work_dir / "out.json"
        sarif_path = work_dir / "out.sarif"
        gate_path = work_dir / "G1.json"
        gate_path.write_text(json.dumps(_base_gate()), encoding="utf-8")
        env = {"VIBESEC_SYFT": str(syft), "TMPDIR": str(work_dir)}
        with mock.patch.dict(os.environ, env), mock.patch("tempfile.tempdir", str(work_dir)), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = g1_sbom.main(
                [
                    "--target", str(repo_dir),
                    "--sbom", str(work_dir / "s.cdx.json"),
                    "--sarif", str(sarif_path),
                    "--json", str(json_path),
                    "--merge-gate", str(gate_path),
                ],
                policy_root=policy_root,
            )
        summary = json.loads(json_path.read_text(encoding="utf-8"))
        gate = json.loads(gate_path.read_text(encoding="utf-8"))
        return rc, summary, gate, sarif_path

    def test_same_directory_include_passes_when_all_pinned_packages_are_in_sbom(self):
        with TempRepo() as r, tempfile.TemporaryDirectory() as out_dir:
            r.write("requirements/sibling.in", "pytest==8.0.0\n")
            r.write("requirements/dev.txt", "requests==2.31.0\n-r sibling.in\n")
            r.commit()
            sbom = _bom("pkg:pypi/requests@2.31.0", "pkg:pypi/pytest@8.0.0")
            summary = g1_sbom.run(r.dir, "HEAD", pathlib.Path(out_dir, "sbom.cdx.json"), _fake_syft(sbom))
            self.assertEqual(summary["status"], "pass", summary)
            self.assertIsNone(summary["status_reason"])
            self.assertEqual(summary["lockfiles"]["requirements/dev.txt"], {"pinned": 2, "missing": []})

    def test_upward_include_within_project_root_with_complete_sbom(self):
        # #270：邊界改為專案根目錄（匯出的樹）後，子目錄 requirements 往上 -r ../base.in 可解析且齊全 → pass
        with TempRepo() as r, tempfile.TemporaryDirectory() as out_dir:
            r.write("base.in", "pytest==8.0.0\n")
            r.write("requirements/dev.txt", "requests==2.31.0\n-r ../base.in\n")
            r.commit()
            sbom = _bom("pkg:pypi/requests@2.31.0", "pkg:pypi/pytest@8.0.0")
            summary = g1_sbom.run(r.dir, "HEAD", pathlib.Path(out_dir, "sbom.cdx.json"), _fake_syft(sbom))
            self.assertEqual(summary["status"], "pass", summary)
            self.assertIsNone(summary["status_reason"])
            self.assertEqual(summary["lockfiles"]["requirements/dev.txt"], {"pinned": 2, "missing": []})

    def test_upward_include_within_project_root_missing_package_from_main_entrypoint(self):
        # #270：../base.in 納入核對後，其中釘選的 pytest==8.0.0 若不在 SBOM → fail 並發出 sbom-incomplete 發現
        with TempRepo() as r, tempfile.TemporaryDirectory() as d, temp_policy_root() as pr:
            r.write("base.in", "pytest==8.0.0\n")
            r.write("requirements/dev.txt", "requests==2.31.0\n-r ../base.in\n")
            r.commit()
            tier = Policy(pr).tier(g1_sbom.RULE)
            rc, summary, gate, sarif_path = self._run_main(
                r.dir, pathlib.Path(d), pr, _bom("pkg:pypi/requests@2.31.0")
            )
            want_fc = {"blocking": 1, "advisory": 0} if tier == "blocking" else {"blocking": 0, "advisory": 1}
            self.assertEqual(rc, 1 if tier == "blocking" else 0, summary)
            self.assertEqual(summary["status"], "fail", summary)
            self.assertEqual(summary["lockfiles"]["requirements/dev.txt"], {"pinned": 2, "missing": ["pytest@8.0.0"]})
            self.assertTrue(sarif_path.is_file(), "fail 時應寫出 SARIF")
            results = json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]["results"]
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["ruleId"], g1_sbom.RULE)
            self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "requirements/dev.txt")
            self.assertEqual(gate["findings_count"], want_fc)
            self.assertEqual(gate["coverage"][0]["state"], "fail")

    def test_upward_include_chaining_out_of_project_root_stays_incomplete(self):
        # 往上包含到專案根目錄內的 base.in 後，若 base.in 再往上 -r ../outside.in 超出專案根目錄，仍須回 incomplete
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "outside.in").write_text("idna==3.10\n", encoding="utf-8")
            tree = pathlib.Path(d, "src")
            (tree / "requirements").mkdir(parents=True)
            (tree / "base.in").write_text("pytest==8.0.0\n-r ../outside.in\n", encoding="utf-8")
            (tree / "requirements/dev.txt").write_text("requests==2.31.0\n-r ../base.in\n", encoding="utf-8")
            sbom = _bom("pkg:pypi/requests@2.31.0", "pkg:pypi/pytest@8.0.0", "pkg:pypi/idna@3.10")
            summary = g1_sbom.check(sbom, tree)
            self.assertEqual(summary["status"], "incomplete", summary)
            self.assertEqual(summary["lockfiles"]["requirements/dev.txt"], {"pinned": 2, "missing": []})
            self.assertIn("requirements/dev.txt：1 筆無法解析或不是 registry 來源", summary["status_reason"] or "")

    def test_include_escaping_project_root_is_incomplete_even_when_outside_file_exists(self):
        # 即使匯出樹父目錄與上層暫存目錄真有同名檔案、且套件已在 SBOM，超出專案根目錄的 -r 仍必須回 incomplete（exit 2）
        with TempRepo() as r, tempfile.TemporaryDirectory() as tmp, temp_policy_root() as pr:
            work_dir = pathlib.Path(tmp)
            (work_dir / "outside.in").write_text("idna==3.10\n", encoding="utf-8")
            r.write("requirements/dev.txt", "requests==2.31.0\n-r ../../../outside.in\n")
            r.commit()
            rc, summary, _gate, _sarif = self._run_main(
                r.dir, work_dir, pr, _bom("pkg:pypi/requests@2.31.0", "pkg:pypi/idna@3.10")
            )
            self.assertEqual(rc, 2)
            self.assertEqual(summary["status"], "incomplete", summary)
            self.assertIn("requirements/dev.txt：1 筆無法解析或不是 registry 來源", summary["status_reason"] or "")

        # 緊鄰匯出樹上一層（../outside.in）真有檔案時，check(sbom, tree) 也一樣擋下（防止 root 誤傳 tree.parent）
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "outside.in").write_text("idna==3.10\n", encoding="utf-8")
            tree = pathlib.Path(d, "src")
            (tree / "requirements").mkdir(parents=True)
            (tree / "requirements/dev.txt").write_text("requests==2.31.0\n-r ../../outside.in\n", encoding="utf-8")
            summary = g1_sbom.check(_bom("pkg:pypi/requests@2.31.0", "pkg:pypi/idna@3.10"), tree)
            self.assertEqual(summary["status"], "incomplete", summary)
            self.assertIn("requirements/dev.txt：1 筆無法解析或不是 registry 來源", summary["status_reason"] or "")


if __name__ == "__main__":
    unittest.main()


class SyftWorkingDirectoryTests(unittest.TestCase):
    """#599：syft 會載入工作目錄的 .syft.yaml（以 syft 1.38.0 的 `config --load` 實測），exclude 可讓套件不進 SBOM。
    run_syft 必須在空的暫存目錄執行，不得繼承呼叫端（CI 為 PR head 工作區）的工作目錄。"""

    def test_unsupported_ecosystem_only_is_incomplete(self):
        """#398：受驗樹只有 Cargo.lock → SBOM 核對 incomplete（以前沒有可核對的鎖定檔，摘要是 pass）。"""
        with tempfile.TemporaryDirectory() as d:
            tree = pathlib.Path(d)
            (tree / "Cargo.lock").write_text("# rust\n", encoding="utf-8")
            s = g1_sbom.check(_bom(), tree)
        self.assertEqual(s["status"], "incomplete")
        self.assertIn("rust：Cargo.lock", s["status_reason"] or "")

    def test_unsupported_ecosystem_next_to_npm_lockfile(self):
        """package-lock.json 加 go.sum，npm 套件都在 SBOM：incomplete（因為 go.sum），npm 的核對結果照常記錄。"""
        lock = {"name": "x", "lockfileVersion": 3, "packages": {"": {"name": "x"},
                "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}
        with tempfile.TemporaryDirectory() as d:
            tree = pathlib.Path(d)
            (tree / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            (tree / "svc").mkdir()
            (tree / "svc/go.sum").write_text("example.com/m v1.0.0 h1:x\n", encoding="utf-8")
            s = g1_sbom.check(_bom("pkg:npm/left-pad@1.3.0"), tree)
            (tree / "svc/go.sum").unlink()
            clean = g1_sbom.check(_bom("pkg:npm/left-pad@1.3.0"), tree)
        self.assertEqual(s["status"], "incomplete")
        self.assertIn("go：svc/go.sum", s["status_reason"] or "")
        self.assertEqual(s["lockfiles"], {"package-lock.json": {"pinned": 1, "missing": []}})
        self.assertEqual((clean["status"], clean["status_reason"]), ("pass", None))   # 只有 npm 鎖定檔：與以前相同

    def test_run_syft_runs_in_an_empty_directory_not_the_caller_cwd(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            caller = d / "caller"
            caller.mkdir()
            (caller / ".syft.yaml").write_text("exclude: ['./**']\n", encoding="utf-8")
            record = d / "cwd.txt"
            script = d / "syft"
            script.write_text(
                "#!/bin/sh\n"
                f'pwd > "{record}"; ls -A >> "{record}"\n'
                'for a; do case $a in cyclonedx-json=*) printf \'{"bomFormat":"CycloneDX","components":[]}\' '
                '> "${a#cyclonedx-json=}";; esac; done\n',
                encoding="utf-8",
            )
            script.chmod(0o755)
            tree = d / "tree"
            tree.mkdir()
            old = os.getcwd()
            os.chdir(caller)
            try:
                g1_sbom.run_syft(pathlib.Path("../tree"), pathlib.Path("../out.json"), str(script))
            finally:
                os.chdir(old)
            lines = record.read_text(encoding="utf-8").splitlines()
            self.assertNotEqual(pathlib.Path(lines[0]).resolve(), caller.resolve(), "syft 在呼叫端的工作目錄執行")
            self.assertEqual(lines[1:], [], f"syft 的工作目錄不是空的：{lines[1:]}")
            self.assertTrue((d / "out.json").is_file(), "相對路徑的輸出應寫到呼叫端解析的位置")


class SbomDecodingAndDiamondTests(unittest.TestCase):
    """#311 接縫 C：SBOM 核對與快篩共用清單解碼。含 BOM 的 UTF-16 與鑽石 -r 照常核對；亂碼或含 NUL 的鎖定檔記 incomplete
    （以前 errors="ignore" 抽不出釘選套件，pinned 0 照樣 pass，或把鑽石 -r 誤報成循環）。"""

    def setUp(self):
        isolated_git_environment(self)

    def check(self, files):
        with TempRepo() as r:
            for rel, data in files.items():
                p = r.dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            r.commit()
            try:
                return g1_sbom.check(_bom("pkg:pypi/requests@2.31.0", "pkg:pypi/six@1.16.0"), r.dir)
            except Exception as e:
                self.fail(f"check 拋出未捕捉的例外：{type(e).__name__}: {e}")

    def test_utf16_bom_lockfile_is_checked(self):
        reqs = "requests==2.31.0\nsix==1.16.0\n"
        for label, data in (("utf-16-le", b"\xff\xfe" + reqs.encode("utf-16-le")),
                            ("utf-16-be", b"\xfe\xff" + reqs.encode("utf-16-be"))):
            with self.subTest(label):
                s = self.check({"requirements.txt": data})
                self.assertEqual((s["status"], s["lockfiles"]["requirements.txt"]), ("pass", {"pinned": 2, "missing": []}))

    def test_diamond_includes_are_checked(self):
        s = self.check({"requirements.txt": b"-r a.txt\n-r b.txt\n", "a.txt": b"-r common.txt\nrequests==2.31.0\n",
                        "b.txt": b"-r common.txt\n", "common.txt": b"six==1.16.0\n"})
        self.assertEqual((s["status"], s["status_reason"]), ("pass", None))
        self.assertEqual(s["lockfiles"]["requirements.txt"], {"pinned": 2, "missing": []})

    def test_garbled_or_nul_lockfiles_are_incomplete(self):
        for label, data in (("亂碼", b"requests==2.31.0\nevil\xe9==1.0.0\n"),
                            ("NUL", "requests==2.31.0\n".encode("utf-16-le"))):
            with self.subTest(label):
                s = self.check({"requirements.txt": data})
                self.assertEqual(s["status"], "incomplete")
                self.assertIn("requirements.txt", s["status_reason"])
