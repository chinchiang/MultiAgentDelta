#!/usr/bin/env bash
# c-claude 容器的進入點（#719）：第一次啟動時從 GitHub 全新 clone repo 到 /work/repo，
# 依雜湊鎖定檔建立 Python 環境，然後執行指定的指令（預設 bash）。重複啟動時不重新 clone。
set -euo pipefail

REPO_URL=https://github.com/chinchiang/MultiAgentDelta.git
REPO=/work/repo
VENV=/work/venv

if [ ! -d "$REPO/.git" ]; then
  echo "c-claude：從 $REPO_URL clone 到 $REPO"
  git clone --quiet "$REPO_URL" "$REPO"
fi

# scratch/ 是獨立的 named volume，以 symlink 接進 repo；不進版控
ln -sfn /work/scratch "$REPO/scratch"
grep -qxF '/scratch' "$REPO/.git/info/exclude" 2>/dev/null || echo '/scratch' >> "$REPO/.git/info/exclude"

# Python 套件只從雜湊鎖定檔安裝（與 CI 相同，#533）；鎖定檔改變時重建
REQ="$REPO/requirements-ci.txt"
STAMP="$VENV/.requirements-ci.sha256"
want=$(sha256sum "$REQ" | cut -d' ' -f1)
if [ ! -x "$VENV/bin/python3" ] || [ "$(cat "$STAMP" 2>/dev/null)" != "$want" ]; then
  echo "c-claude：以 requirements-ci.txt（--require-hashes）建立 $VENV"
  rm -rf "$VENV"
  python3 -m venv "$VENV"
  "$VENV/bin/python3" -I -m pip install --quiet --disable-pip-version-check --require-hashes -r "$REQ"
  echo "$want" > "$STAMP"
fi

# GH_TOKEN 由主機的環境變數傳入；讓 git push 經 gh 取得憑證（設定寫在 GIT_CONFIG_GLOBAL，不寫 token 本身）
if [ -n "${GH_TOKEN:-}" ]; then
  gh auth setup-git
fi

cd "$REPO"
exec "$@"
