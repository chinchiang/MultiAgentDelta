#!/usr/bin/env bash
# 每次使用新專案與新卷，無須登入或提供任何模型憑證。
set -euo pipefail
cd "$(dirname "$0")"
project="revision-$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
compose() { docker-compose -f compose.yaml --env-file /dev/null -p "$project" "$@"; }
trap 'compose down --volumes --rmi local' EXIT
compose build --build-arg "SEED_REV=$(git rev-parse origin/main)" agent
compose build broker
compose up -d --wait broker
probe() {
  compose run --rm --no-deps -T agent python3 -I - "$1" <<'PY'
import os, re, socket, sys
assert os.getuid() == 1000
assert set(os.listdir("/sys/class/net")) == {"lo"}
# Python 官方映像的公開簽章指紋。
assert re.fullmatch("[A-F0-9]{40}", os.environ.pop("GPG_KEY"))
assert not any(k.endswith(("_TOKEN", "_KEY", "_PASSWORD")) for k in os.environ)
def ask(data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(3)
        client.connect("/run/vibesec/revision.sock")
        client.send(data)
        return client.recv(80)
if sys.argv[1] == "up":
    assert ask(b"https://example.invalid") == b"denied"
    value = ask(b"main")
    assert re.fullmatch(b"[0-9a-f]{40}", value)
    print(value.decode())
else:
    try:
        ask(b"main")
    except (FileNotFoundError, ConnectionRefusedError):
        print("出口已關閉")
    else:
        raise RuntimeError("出口仍可用")
PY
}
probe up
compose stop broker
probe down
