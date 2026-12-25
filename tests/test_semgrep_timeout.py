"""本機、CI 與 pre-commit 的 semgrep 單一規則逾時要一致（預設 5 秒會讓大檔的規則逾時、整檔被跳過）。"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import g3_sast  # noqa: E402


def test_workflows_use_same_rule_timeout():
    found = []
    for name in ("pr-gates.yml", "nightly-full.yml"):
        for line in (ROOT / ".github/workflows" / name).read_text(encoding="utf-8").splitlines():
            if re.match(r"\s*semgrep (ci|scan) ", line):
                assert f"--timeout {g3_sast.SEMGREP_RULE_TIMEOUT} " in line, f"{name}: {line.strip()}"
                found.append(name)
    assert found == ["pr-gates.yml", "nightly-full.yml"]


def test_pre_commit_uses_same_rule_timeout():
    text = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert f'"--timeout={g3_sast.SEMGREP_RULE_TIMEOUT}"' in text
