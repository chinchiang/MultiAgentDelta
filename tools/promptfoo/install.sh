#!/usr/bin/env bash
# 僅從受信任樹取用鎖定檔。工作區設定與使用者 npm 設定不進入安裝環境。
set -euo pipefail
src=_trusted/tools/promptfoo
for path in _trusted _trusted/tools "$src"; do
  [[ -d "$path" && ! -L "$path" ]] || { echo "::error::找不到受信任的 Promptfoo 目錄"; exit 2; }
done
for file in package.json package-lock.json verify_lock.py; do
  [[ -f "$src/$file" && ! -L "$src/$file" ]] || { echo "::error::未取得受信任的 $file"; exit 2; }
done
dest="${RUNNER_TEMP:?}/promptfoo"
mkdir -m 700 "$dest"
cp "$src/package.json" "$src/package-lock.json" "$dest/"
python3 -I "$src/verify_lock.py" "$dest" --version "${PROMPTFOO_VERSION:?}" --online
cd "$dest"
export NPM_CONFIG_USERCONFIG=/dev/null NPM_CONFIG_GLOBALCONFIG="$dest/empty-global.npmrc"
npm audit --ignore-scripts --package-lock-only --audit-level=low --registry=https://registry.npmjs.org/
npm ci --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org/
test -x node_modules/.bin/promptfoo
test "$(realpath node_modules/.bin/promptfoo)" != "$dest/node_modules/.bin/promptfoo"
case "$(realpath node_modules/.bin/promptfoo)" in
  "$dest"/node_modules/promptfoo/*) ;;
  *) echo "::error::執行檔不在核准的套件目錄"; exit 2 ;;
esac
