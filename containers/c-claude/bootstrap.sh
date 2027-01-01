#!/usr/bin/env bash
# c-claude 容器的進入點（#719）：第一次啟動時從 GitHub 全新 clone repo 到 /work/repo，
# 依雜湊鎖定檔建立 Python 環境，然後執行指定的指令（預設 bash）。重複啟動時不重新 clone。
set -euo pipefail

REPO_URL=https://github.com/chinchiang/MultiAgentDelta.git
REPO=/work/repo
VENV=/work/venv

# 先 clone 到暫存目錄，完成後才改名：clone 中途容器被停掉時，不會留下半套的 $REPO 讓之後的啟動與 HEALTHCHECK 誤以為已完成
if [ ! -d "$REPO/.git" ]; then
  echo "c-claude：從 $REPO_URL clone 到 $REPO"
  rm -rf "$REPO.partial"
  git clone --quiet "$REPO_URL" "$REPO.partial"
  mv "$REPO.partial" "$REPO"
fi

# scratch/ 是獨立的 named volume，以 symlink 接進 repo；不進版控。
# 已經是實體目錄時（例如 repo 追蹤了 scratch/），ln 會把 symlink 建在它裡面，交接檔就不在 volume 上，所以停下來
if [ -e "$REPO/scratch" ] && [ ! -L "$REPO/scratch" ]; then
  echo "c-claude：$REPO/scratch 已存在而且不是 symlink，無法接上 scratch volume；請先處理它" >&2
  exit 1
fi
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

# gitleaks 依 nightly 的釘選版本下載並核對雜湊（快取在 volume，之後不再下載）；拿不到時只提醒，
# 推送前的本機 gitleaks（workflow.md 第 7 步）自己會再要求它
cd "$REPO"
if VIBESEC_GITLEAKS=$(python3 -I scripts/fetch_gitleaks.py 2>/dev/null | tail -n 1) && [ -x "$VIBESEC_GITLEAKS" ]; then
  export VIBESEC_GITLEAKS
else
  unset VIBESEC_GITLEAKS
  echo "c-claude：gitleaks 沒有就位（python3 -I scripts/fetch_gitleaks.py 看原因）" >&2
fi

exec "$@"
