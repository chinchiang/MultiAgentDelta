"""staging-blackbox 的 G6 promptfoo 接線（#320 PR 1）：promptfoo 只能讀依受測服務宣告產生的設定，g6_gate 要帶略過清單。"""
from __future__ import annotations

import copy
import pathlib
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants as ci  # noqa: E402

WF = yaml.safe_load((ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8"))


def mutate(step_prefix: str, old: str, new: str) -> dict:
    """WF 的副本：名稱以 step_prefix 開頭的步驟，run 裡的 old 換成 new（old 必須恰好出現一次）。"""
    wf = copy.deepcopy(WF)
    steps = [step for _, step in ci._matching_steps(wf, step_prefix)]
    hits = sum(str(step.get("run") or "").count(old) for step in steps)
    assert hits == 1, (step_prefix, old, hits)
    for step in steps:
        step["run"] = str(step.get("run") or "").replace(old, new)
    return wf


EVAL, RED, GATE = ci.G6_EVAL_STEP, ci.G6_REDTEAM_STEP, ci.G6_GATE_STEP


class G6PromptfooWiringTests(unittest.TestCase):
    def test_staging_workflow_is_wired(self):
        self.assertEqual(ci.g6_promptfoo_wiring(WF), [])

    def test_regressions_are_reported(self):
        cases = {
            "eval contains inline code": (
                EVAL, "# 退出碼 100 = 有測試失敗", "python3 - <<'PY'\nprint(1)\nPY\n# 退出碼 100 = 有測試失敗"),
            "eval reads the trusted template directly": (
                EVAL, 'eval -c "$RUNNER_TEMP/promptfoo-tests.yaml"', "eval -c _trusted/config/promptfoo/tests.yaml"),
            "eval renderer without -I": (
                EVAL, "python3 -I _trusted/scripts/g6_promptfoo_config.py", "python3 _trusted/scripts/g6_promptfoo_config.py"),
            "eval renderer from the branch": (
                EVAL, "python3 -I _trusted/scripts/g6_promptfoo_config.py", "python3 -I scripts/g6_promptfoo_config.py"),
            "eval ignores the renderer exit code": (EVAL, 'case "$prc" in', 'case "$other" in'),
            "eval runs promptfoo when undeclared": (
                EVAL, "3) echo '::notice::G6 promptfoo eval 未執行：受測服務沒有 llm 宣告（記為 untested）'; exit 0 ;;", "3) ;;"),
            "eval without a catch-all branch": (
                EVAL, '*) echo \'::warning::G6 promptfoo eval 未執行：無法依宣告產生設定（exit \'"${prc}"\'），記為 untested\'; exit 0 ;;', ""),
            "eval renders from another template": (
                EVAL, "--template _trusted/config/promptfoo/tests.yaml", "--template config/promptfoo/tests.yaml"),
            "redteam runs the provider output, not the rendered config": (
                RED, 'redteam run -c "$RUNNER_TEMP/promptfoo-redteam.rendered.yaml"', 'redteam run -c "$RUNNER_TEMP/promptfoo-redteam.yaml"'),
            "redteam renders from the trusted template instead of the provider output": (
                RED, '--template "$RUNNER_TEMP/promptfoo-redteam.yaml"', "--template _trusted/config/promptfoo/promptfooconfig.yaml"),
            "redteam ignores the renderer exit code": (RED, 'case "$prc" in', 'case "$other" in'),
            "gate without eval skips": (GATE, "--profile-skips reports/g6-profile-skips-eval.json", ""),
            "garak without skips": (ci.G6_GARAK_STEP, " --skips reports/g6-profile-skips-garak.json", ""),
            "garak renderer without -I": (
                ci.G6_GARAK_STEP, "python3 -I _trusted/scripts/garak_config.py", "python3 _trusted/scripts/garak_config.py"),
            "garak renderer from the branch": (
                ci.G6_GARAK_STEP, "python3 -I _trusted/scripts/garak_config.py", "python3 -I scripts/garak_config.py"),
            "garak renderer without --root": (ci.G6_GARAK_STEP, "--root _trusted ", ""),
            "garak runs another config": (
                ci.G6_GARAK_STEP, 'garak --config "$RUNNER_TEMP/garak.yaml"', "garak --config _trusted/config/garak/vibesec.probes.yaml"),
            "gate echoes garak skips instead of passing them": (
                GATE, "&& args+=(--profile-skips reports/g6-profile-skips-garak.json)",
                '&& echo "--profile-skips reports/g6-profile-skips-garak.json"'),
            "gate passes another garak skips file": (
                GATE, "args+=(--profile-skips reports/g6-profile-skips-garak.json)", "args+=(--profile-skips reports/g6-profile-skips-garak.json.bak)"),
            "gate without garak skips": (
                GATE, "[ -f reports/g6-profile-skips-garak.json ] && args+=(--profile-skips reports/g6-profile-skips-garak.json)", ""),
            "gate compares against the trusted redteam template": (
                GATE, '--redteam-config "$RUNNER_TEMP/promptfoo-redteam.rendered.yaml"',
                "--redteam-config _trusted/config/promptfoo/promptfooconfig.yaml"),
        }
        for label, (step, old, new) in cases.items():
            with self.subTest(case=label):
                self.assertTrue(ci.g6_promptfoo_wiring(mutate(step, old, new)), label)

    def test_comments_do_not_count(self):
        # 註解裡有一份完整、正確的產生指令，實際執行的卻是本分支的腳本：要回報
        wf = copy.deepcopy(WF)
        for _, step in ci._matching_steps(wf, EVAL):
                    run = step["run"]
                    start = run.index("python3 -I _trusted/scripts/g6_promptfoo_config.py")
                    end = run.index("prc=$?", start) + len("prc=$?")
                    full = " ".join(part.strip().rstrip("\\").strip() for part in run[start:end].splitlines())
                    real = run[start:end].replace("python3 -I _trusted/scripts/", "python3 -I scripts/")
                    step["run"] = run[:start] + "# " + full + "\n" + real + run[end:]
        problems = ci.g6_promptfoo_wiring(wf)
        self.assertTrue(any("依受測服務宣告產生" in m for m in problems), problems)

    def test_missing_renderer_is_named(self):
        wf = mutate(EVAL, "python3 -I _trusted/scripts/g6_promptfoo_config.py", "python3 -I scripts/g6_promptfoo_config.py")
        self.assertTrue(any("依受測服務宣告產生" in m for m in ci.g6_promptfoo_wiring(wf)))

    def test_missing_steps_are_reported(self):
        wf = copy.deepcopy(WF)
        for job in wf["jobs"].values():
            job["steps"] = [s for s in job.get("steps") or [] if not str(s.get("name") or "").startswith(EVAL)]
        self.assertTrue(ci.g6_promptfoo_wiring(wf))


if __name__ == "__main__":
    unittest.main()
