"""G1 VS-G1-INSTALL-HOOK：PyPI --hash=sha256 wheel-only 鎖定檔驗證測試。"""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from datetime import date

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g1_manifests as gm  # noqa: E402
import g1_registry as gr  # noqa: E402
import g1_screen as gs  # noqa: E402
from g1_git import SubprocessGit  # noqa: E402
from vibesec_policy import Policy  # noqa: E402


OLD = "2024-01-01T00:00:00Z"
WHL_H1 = "a" * 64
WHL_H2 = "b" * 64
SDIST_H = "c" * 64
YANKED_H = "d" * 64


class G1WheelOnlyHashLockTests(unittest.TestCase):
    def _screen_req(self, req_text: str, facts: gr.Facts, extra_files: dict[str, str] | None = None):
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            (dp / "requirements-lock.txt").write_text(req_text, encoding="utf-8")
            manifests = ["requirements-lock.txt"]
            for name, content in (extra_files or {}).items():
                (dp / name).write_text(content, encoding="utf-8")
                manifests.append(name)
            reg = gr.FakeRegistry({("pypi", facts.name, facts.version): gr.Found(facts)})
            env = gs.build_env(Policy(ROOT), git=SubprocessGit(dp), registry=reg, config_root=ROOT,
                               today=date(2026, 12, 30))
            out = gs.screen(gs.Request(target=dp, manifests=tuple(manifests)), env)
            cov = next(c for c in out.coverage if c["control_id"] == "VS-G1-INSTALL-HOOK")
            return out, cov

    def test_parse_manifest_extracts_continued_sha256_hashes_and_rejects_non_sha256(self):
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            f = dp / "requirements-lock.txt"
            f.write_text(
                f"cryptography==50.0.2 \\\n"
                f"    --hash=sha256:{WHL_H1} \\\n"
                f"    --hash=sha256:{WHL_H2}\n"
                f"badhash==1.0.0 \\\n"
                f"    --hash=sha512:{'e' * 128}\n"
                f"nohash==2.0.0\n",
                encoding="utf-8",
            )
            parsed = gm.parse_manifest([f], root=dp)
            by_name = {e.name: e for e in parsed.entries}
            self.assertEqual(by_name["cryptography"].hashes, (WHL_H1, WHL_H2))
            self.assertEqual(by_name["badhash"].hashes, ())
            self.assertEqual(by_name["nohash"].hashes, ())

    def test_registry_collects_only_non_yanked_wheel_sha256s(self):
        rel = [
            {"packagetype": "bdist_wheel", "filename": "x-1.0-cp311-manylinux.whl",
             "digests": {"sha256": WHL_H1.upper()}, "yanked": False},
            {"packagetype": "bdist_wheel", "filename": "x-1.0-yanked.whl",
             "digests": {"sha256": YANKED_H}, "yanked": True},
            {"packagetype": "sdist", "filename": "x-1.0.tar.gz",
             "digests": {"sha256": SDIST_H}, "yanked": False},
        ]
        self.assertEqual(gr._pypi_wheel_sha256s(rel), frozenset({WHL_H1}))

    def test_wheel_only_hash_lock_passes_install_hook_for_platform_wheel_package(self):
        facts = gr.Facts("pypi", "cryptography", "50.0.2", OLD, None, None, OLD, 50,
                         pypi_wheel_safe=False, wheel_sha256s=frozenset({WHL_H1, WHL_H2}))
        req = f"cryptography==50.0.2 \\\n    --hash=sha256:{WHL_H1} \\\n    --hash=sha256:{WHL_H2}\n"
        out, cov = self._screen_req(req, facts)
        self.assertEqual(cov["state"], "pass", cov)
        self.assertEqual(out.status, "pass")

    def test_sdist_hash_or_unhashed_or_yanked_hash_stays_untested(self):
        facts = gr.Facts("pypi", "cryptography", "50.0.2", OLD, None, None, OLD, 50,
                         pypi_wheel_safe=False, wheel_sha256s=frozenset({WHL_H1}))
        # 1) 混入 sdist 雜湊 → untested
        req_mixed = f"cryptography==50.0.2 \\\n    --hash=sha256:{WHL_H1} \\\n    --hash=sha256:{SDIST_H}\n"
        out1, cov1 = self._screen_req(req_mixed, facts)
        self.assertEqual((out1.status, cov1["state"]), ("incomplete", "untested"))

        # 2) 未釘選雜湊 → untested
        out2, cov2 = self._screen_req("cryptography==50.0.2\n", facts)
        self.assertEqual((out2.status, cov2["state"]), ("incomplete", "untested"))

        # 3) 雜湊對應 yanked wheel（不在 wheel_sha256s）→ untested
        out3, cov3 = self._screen_req(f"cryptography==50.0.2 --hash=sha256:{YANKED_H}\n", facts)
        self.assertEqual((out3.status, cov3["state"]), ("incomplete", "untested"))

        # 4) 同一套件在另一份清單未釘選雜湊 → 保守降回 untested
        out4, cov4 = self._screen_req(
            f"cryptography==50.0.2 --hash=sha256:{WHL_H1}\n",
            facts,
            extra_files={"requirements-extra.txt": "cryptography==50.0.2\n"},
        )
        self.assertEqual((out4.status, cov4["state"]), ("incomplete", "untested"))


if __name__ == "__main__":
    unittest.main()
