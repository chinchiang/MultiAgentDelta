"""vibesec-pip-install 的 pip 不受受驗樹影響（#533）。 / The locked pip install is not shadowed by the project tree.

`python3 -m pip` 會把目前目錄放在 sys.path 最前面；這個 composite action 在受驗樹（PR head）的根目錄執行，
PR 在根目錄放一個 `pip/` 套件就會取代真正的 pip 被執行，可以改寫同一工作區的 _trusted/。
這裡取 action 實際使用的直譯器旗標，在放了假 `pip/__main__.py` 的目錄執行，確認跑的是真正的 pip。
"""
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/vibesec-pip-install/action.yml"
SENTINEL = "VIBESEC-SHADOWED-PIP"


def install_command_flags() -> list[str]:
    """action 中執行 `-m pip install` 那一行的直譯器旗標（python3 與 -m 之間）。"""
    steps = (yaml.safe_load(ACTION.read_text(encoding="utf-8")).get("runs") or {}).get("steps") or []
    lines = [ln for st in steps for ln in str(st.get("run") or "").splitlines()
             if not ln.lstrip().startswith("#") and re.search(r"\s-m\s+pip\s+install\b", ln)]
    if len(lines) != 1:
        raise AssertionError(f"預期 action 只有一行 -m pip install，找到 {len(lines)} 行")
    m = re.search(r"\bpython3?((?:\s+-[^\s-]\S*)*?)\s+-m\s+pip\b", lines[0])
    if not m:
        raise AssertionError(f"找不到 python3 -m pip 的呼叫：{lines[0].strip()}")
    return m.group(1).split()


class LockedPipInstall(unittest.TestCase):
    def test_a_pip_package_in_the_project_tree_does_not_replace_the_real_pip(self):
        flags = install_command_flags()
        with tempfile.TemporaryDirectory() as d:
            fake = pathlib.Path(d, "pip")
            fake.mkdir()
            (fake / "__init__.py").write_text("", encoding="utf-8")
            (fake / "__main__.py").write_text(f"print({SENTINEL!r})\n", encoding="utf-8")
            p = subprocess.run([sys.executable, "-X", "utf8", *flags, "-m", "pip", "--version"], cwd=d,
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        self.assertNotIn(SENTINEL, p.stdout + p.stderr, f"受驗樹的 pip/ 取代了真正的 pip（旗標 {flags}）")
        with tempfile.TemporaryDirectory() as empty:   # 同樣的旗標在沒有假 pip 的目錄能不能執行 pip（CI 的 setup-python 有）
            probe = subprocess.run([sys.executable, "-X", "utf8", *flags, "-m", "pip", "--version"], cwd=empty,
                                   capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if probe.returncode != 0:
            self.skipTest(f"這個直譯器以旗標 {flags} 執行不了 pip（{probe.stderr.strip()[:120]}）：只驗證了假 pip 沒有被執行")
        self.assertEqual(p.returncode, 0, f"真正的 pip 沒有執行成功：{p.stderr.strip()}")
        self.assertIn("pip ", p.stdout, "輸出不是 pip --version")


if __name__ == "__main__":
    unittest.main()
