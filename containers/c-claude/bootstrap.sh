#!/usr/bin/env bash
# c-claude 容器的進入點（#719）：建置時從 GitHub 全新 clone repo 到 /work/repo，
# 依雜湊鎖定檔建立 Python 環境，然後執行指定的指令（預設 bash）。重複啟動保留工作樹。
set -euo pipefail

REPO_URL=https://github.com/chinchiang/MultiAgentDelta.git
REPO=/work/repo
VENV=/work/venv
export PATH=/usr/local/bin:/usr/bin:/bin
# 建置時不使用操作憑證。
unset GH_TOKEN GITHUB_TOKEN ANTHROPIC_API_KEY

# 工作樹可能仍在受驗 PR。另取 main 的同一次提交，不使用工作樹的 remote、全域設定、鎖定檔或下載腳本。
TRUSTED=$(mktemp -d /tmp/c-claude-main.XXXXXXXX)
trap 'rm -rf -- "$TRUSTED"' EXIT
env -u GH_TOKEN -u ANTHROPIC_API_KEY GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
  git -C "$TRUSTED" clone --quiet --depth 1 --no-tags --single-branch --branch main --no-checkout "$REPO_URL" source
test -n "${SEED_REV:-}"
test "$(git -C "$TRUSTED/source" rev-parse HEAD)" = "$SEED_REV"
mkdir -p "$TRUSTED/scripts" "$TRUSTED/.github/workflows"
for file in requirements-ci.txt scripts/fetch_gitleaks.py .github/workflows/nightly-full.yml; do
  GIT_CONFIG_GLOBAL=/dev/null git -C "$TRUSTED/source" show "HEAD:$file" > "$TRUSTED/$file"
  test -s "$TRUSTED/$file"
done

# 先 clone 到暫存目錄，完成後才改名：clone 中途容器被停掉時，不會留下半套的 $REPO 讓之後的啟動與 HEALTHCHECK 誤以為已完成
if [ ! -d "$REPO/.git" ]; then
  echo "c-claude：從 $REPO_URL clone 到 $REPO"
  rm -rf "$REPO.partial"
  git clone --quiet --no-local "$TRUSTED/source" "$REPO.partial"
  git -C "$REPO.partial" remote set-url origin "$REPO_URL"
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
REQ="$TRUSTED/requirements-ci.txt"
STAMP="$VENV/.requirements-ci.sha256"
want=$(sha256sum "$REQ" | cut -d' ' -f1)
if [ ! -x "$VENV/bin/python3" ] || [ "$(cat "$STAMP" 2>/dev/null)" != "$want" ]; then
  echo "c-claude：以 requirements-ci.txt（--require-hashes）建立 $VENV"
  rm -rf "$VENV"
  python3 -I -m venv "$VENV"
  "$VENV/bin/python3" -I -m pip install --quiet --disable-pip-version-check --require-hashes -r "$REQ"
  echo "$want" > "$STAMP"
fi

# 建置失敗時不得交付缺少掃描工具的映像。
binary=$(python3 -I "$TRUSTED/scripts/fetch_gitleaks.py")
install -m 0755 "$binary" /home/agent/gitleaks
