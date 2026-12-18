"""scripts/lockfile_check.py（#578）：PR 版的鎖定檔以 --require-hashes 實際安裝；雜湊不符 → 檢查失敗。

這裡用真的 venv 與 pip（不連網路）：鎖定檔指向測試當場產生的本機 wheel，雜湊對 → 安裝成功、退出碼 0；
雜湊不符 → pip 拒絕安裝、退出碼 1。挑選規則與步驟順序由腳本的 selftest（假的執行器）涵蓋。
"""
from __future__ import annotations

import base64
import hashlib
import pathlib
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import lockfile_check  # noqa: E402

PKG, VER = "vibesec_lockfile_probe", "1.0"


def build_wheel(d: pathlib.Path) -> pathlib.Path:
    """最小的純 Python wheel（一個模組，無相依）。"""
    whl = d / f"{PKG}-{VER}-py3-none-any.whl"
    info = f"{PKG}-{VER}.dist-info"
    files = {
        f"{PKG}.py": "VALUE = 1\n",
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {PKG}\nVersion: {VER}\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: vibesec-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = []
    for name, body in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(body.encode()).digest()).rstrip(b"=").decode()
        record.append(f"{name},sha256={digest},{len(body.encode())}")
    files[f"{info}/RECORD"] = "\n".join(record + [f"{info}/RECORD,,"]) + "\n"
    with zipfile.ZipFile(whl, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)
    return whl


class RealPipTest(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory(prefix="vibesec-lockfile-")))
        self.root = self.d / "repo"
        self.root.mkdir()
        self.whl = build_wheel(self.d)
        self.sha = hashlib.sha256(self.whl.read_bytes()).hexdigest()
        self.lines = []

    def run_check(self, sha: str) -> int:
        (self.root / "requirements-probe.txt").write_text(
            f"{PKG} @ {self.whl.as_uri()} --hash=sha256:{sha}\n", encoding="utf-8")
        (self.d / "changed.txt").write_text("requirements-probe.txt\n", encoding="utf-8")
        try:
            return lockfile_check.main(["check", "--changed-files", str(self.d / "changed.txt"), "--workdir", str(self.d / "w")],
                                       root=self.root, emit=self.lines.append)
        except Exception as e:   # 紅燈要是 FAIL，不是崩潰
            self.fail(f"main() 不應該拋出 {type(e).__name__}（{e}）")

    def test_matching_hash_installs_and_passes(self):
        self.assertEqual(self.run_check(self.sha), 0, self.lines)
        self.assertTrue((self.d / "w" / "requirements-probe" / "bin" / "python").exists(), "應安裝在暫存 venv 裡")
        self.assertTrue(any("pip install --require-hashes 通過" in str(ln) for ln in self.lines), self.lines)

    def test_hash_mismatch_fails_the_check(self):
        wrong = hashlib.sha256(b"not the wheel").hexdigest()
        self.assertEqual(self.run_check(wrong), 1, self.lines)
        self.assertTrue(any("::error::" in str(ln) and "pip install --require-hashes 失敗" in str(ln) for ln in self.lines),
                        self.lines)

    def test_unhashed_requirement_fails_the_check(self):
        """--require-hashes：鎖定檔裡沒有雜湊的套件也不能安裝。"""
        (self.root / "requirements-probe.txt").write_text(f"{PKG} @ {self.whl.as_uri()}\n", encoding="utf-8")
        (self.d / "changed.txt").write_text("requirements-probe.txt\n", encoding="utf-8")
        rc = lockfile_check.main(["check", "--changed-files", str(self.d / "changed.txt"), "--workdir", str(self.d / "w")],
                                 root=self.root, emit=self.lines.append)
        self.assertEqual(rc, 1, self.lines)


class SelectionTest(unittest.TestCase):
    def test_unrelated_changes_do_not_run_anything(self):
        with tempfile.TemporaryDirectory() as d:
            changed = pathlib.Path(d, "changed.txt")
            changed.write_text("scripts/x.py\ndocs/requirements-ci.txt\n", encoding="utf-8")
            calls = []
            rc = lockfile_check.main(["check", "--changed-files", str(changed), "--workdir", str(pathlib.Path(d, "w"))],
                                     run=lambda *a, **k: calls.append(a) or (0, ""), emit=lambda s: None)
            self.assertEqual((rc, calls), (0, []))

    def test_all_checks_every_lockfile_in_the_repo(self):
        names = lockfile_check.all_lockfiles(lockfile_check.ROOT)
        self.assertIn("requirements-ci.txt", names)
        self.assertEqual(names, sorted(set(names)))
        for n in lockfile_check.SMOKE:
            self.assertIn(n, names, f"SMOKE 登錄了不存在的鎖定檔 {n}")
        for n in lockfile_check.PIP_ARGS:
            self.assertIn(n, names, f"PIP_ARGS 登錄了不存在的鎖定檔 {n}")


if __name__ == "__main__":
    unittest.main()
