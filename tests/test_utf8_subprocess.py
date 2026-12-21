"""#557：子程序的文字輸出以 UTF-8 讀寫，Windows（cp950 等 locale）上的本機驗證才不會誤報。

CI 跑在 Linux（UTF-8 locale），重現不了；這裡檢查程式碼層面的保證：
- 所有 scripts／tests 的 subprocess 呼叫：text=True 必附 encoding、Python 子程序必帶 -X utf8（ci_invariants，validate 也會檢查）；
- g3_sast 以 UTF-8 模式執行 semgrep／checkov（它們是 Python 程式，非 UTF-8 locale 下讀含中文的規則檔會 exit 2）。
"""
import glob
import os
import pathlib
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402
import g3_sast  # noqa: E402


class SubprocessCallsAreUtf8(unittest.TestCase):
    def test_no_call_in_scripts_or_tests_decodes_with_the_locale(self):
        problems = []
        for f in sorted(glob.glob(str(ROOT / "scripts/*.py")) + glob.glob(str(ROOT / "tests/*.py"))):
            for line, msg in ci_invariants.subprocess_utf8_problems(pathlib.Path(f).read_text(encoding="utf-8")):
                problems.append(f"{pathlib.Path(f).relative_to(ROOT)}:{line}: {msg}")
        self.assertEqual(problems, [])


@unittest.skipIf(os.name == "nt", "以 shell 腳本假裝 semgrep")
class G3ToolsRunInUtf8Mode(unittest.TestCase):
    def test_semgrep_and_checkov_get_pythonutf8(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            fake = d / "fake-tool"
            fake.write_text('#!/bin/sh\nprintf "%s" "${PYTHONUTF8:-unset}" > "$SARIF_OUT"\n', encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            sarif = d / "out.sarif"
            env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"}
            env["SARIF_OUT"] = str(sarif)
            with mock.patch.dict(os.environ, env, clear=True):
                row = g3_sast._run("semgrep", str(fake), [], d, sarif, time.monotonic() + 60)
            self.assertEqual(row["state"], "ran", row)
            self.assertEqual(sarif.read_text(encoding="utf-8"), "1")


if __name__ == "__main__":
    unittest.main()
