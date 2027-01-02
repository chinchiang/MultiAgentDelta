"""使用空白的 HOME 與選定的單一地端金鑰啟動受信任的評分 CLI。"""
import os
import sys
import tempfile
from pathlib import Path


def run():
    expected = Path(os.environ["RUNNER_TEMP"]) / "promptfoo-cli/node_modules/.bin/promptfoo"
    if sys.argv[1:4] != [str(expected), "redteam", "run"]:
        sys.exit(2)
    keys = ("ONPREM_VLLM_API_KEY", "GLM_LOCAL_KEY", "DEEPSEEK_LOCAL_KEY")
    env = {k: os.environ[k] for k in keys if os.environ.get(k)}
    if len(env) != 1:
        sys.exit(2)
    home = tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"])
    os.chdir(home)
    env.update(PATH=os.environ["PATH"], VIBESEC_TARGET_URL=os.environ["VIBESEC_TARGET_URL"],
               HOME=home, TMPDIR=home, PROMPTFOO_DISABLE_TELEMETRY="1", PROMPTFOO_DISABLE_UPDATE="1",
               PROMPTFOO_DISABLE_REMOTE_GENERATION="true", npm_config_offline="true")
    os.execve("/usr/bin/timeout", ["timeout", "1800", *sys.argv[1:]], env)


if __name__ == "__main__":
    run()
