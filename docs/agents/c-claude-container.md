[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# c-claude 隔離環境

Claude Code（威脅模型的 `c-claude`）在這個 docker compose 環境裡處理本 repo，看不到主機的任何檔案：沒有家目錄、`~/.ssh`、主機的 `~/.claude`（登入憑證與所有專案的 memory），也沒有工作目錄裡不進版控的檔案。這是 #701 切「私有資料」這一腳的作法；`containers/c-claude/compose.yaml` 是 `read_only_data` 的證據，由 `g0_trifecta` 的 `container_isolation` 驗證（#718）。

## 組成

| 項目 | 說明 |
| --- | --- |
| `containers/c-claude/compose.yaml` | service `c-claude`。沒有 bind mount，只用三個 named volume；不設 `privileged`、`cap_drop: [ALL]`、`no-new-privileges` |
| `containers/c-claude/bootstrap.sh` | 建置時以指定的主線提交準備 repo、Python 鎖定環境與 gitleaks |
| `containers/c-claude/Dockerfile` | 基底映像釘 digest；gh、uv、Node.js、Claude Code 都釘版本，以寫死的 SHA-256 核對（`validate.py` 檢查，#719） |
| `containers/c-claude/managed-settings.json` | Claude Code 的受管設定，容器內的 agent 改不到 |

| volume | 掛載點 | 內容 |
| --- | --- | --- |
| `work` | `/work` | repo（`/work/repo`）、Python 環境、`gitconfig`、快取 |
| `scratch` | `/work/scratch` | 交接檔與暫存檔；以 symlink 接到 `/work/repo/scratch`，已寫進 `.git/info/exclude` |
| `claude-home` | `/home/agent/.claude` | Claude Code 的設定、登入狀態、memory（`CLAUDE_CONFIG_DIR`，`.claude.json` 也在這裡） |

執行時只保留回環介面，限制為 2 CPU、4 GiB、256 個程序或執行緒。建置時才需要網路。主線與指定提交不同會停止建置。

## 需求

Linux amd64、Docker Engine 與 Compose v2。只用受信任工作樹建置。禁止掛載個人資料或加入 .env、Compose 覆寫與個人憑證。

## 啟動與進入

```bash
git fetch origin main
rev=$(git rev-parse origin/main)
cd containers/c-claude
export COMPOSE_PROJECT_NAME="offline-$rev"
docker compose -f compose.yaml build --build-arg SEED_REV="$rev"
docker compose -f compose.yaml run --rm c-claude bash
```

無憑證驗收請在 repo 根目錄執行 `bash containers/c-claude/verify.sh`。會使用獨立的新卷，驗證兩次啟動與 IPv4、IPv6 無對外路由，完成後清理。

## Claude Code 的沙箱

受管設定開啟 Bash 沙箱，並設 `failIfUnavailable: false`。Docker 預設的 seccomp 不允許建立 user namespace，bubblewrap 無法啟動（`bwrap: No permissions to create a new namespace`），所以容器內的 Bash 指令**不經沙箱**執行，`/status` 會顯示沙箱沒有運作。隔離邊界是容器本身。不要為了讓沙箱啟動而放寬容器：`privileged`、`seccomp:unconfined`、`cap_add` 都會讓 `g0_trifecta` 不採信這份證據（#701 Q18）。

## 更新

採用新提交時重跑上述指令，以新專案名稱取得新卷。相同名稱會保留舊工作樹和環境。不要沿用曾登入的卷。清除舊卷前先保存工作。

## memory 與交接檔

容器看不到主機的 `~/.claude`。本專案的 memory 要用時，手動複製一次；**先逐檔檢查內容**，只複製與本 repo 有關、不含祕密與個人資料的檔案，否則等於把私有資料帶回容器。容器內的專案路徑是 `/work/repo`，memory 目錄是 `/home/agent/.claude/projects/-work-repo/memory/`。

```bash
docker compose up -d
docker compose exec -T c-claude mkdir -p /home/agent/.claude/projects/-work-repo/memory
tar -C ~/.claude/projects/<主機的專案目錄>/memory -cf - <要複製的檔案…> \
  | docker compose exec -T c-claude tar -C /home/agent/.claude/projects/-work-repo/memory -xf -
```

第三方 skills（`skills-lock.json` 列的那些）不裝進映像。要用時，以同樣的 tar 方式複製到 `/home/agent/.claude/skills/`，複製前一樣先檢查內容。

交接檔改經由 GitHub（issue 或 PR 留言），或手動複製。從容器取出 `scratch/` 的檔案：

```bash
docker compose exec -T c-claude tar -C /work/scratch -cf - <檔名> | tar -C <主機目錄> -xf -
```

以 `exec` 搭配 tar 複製，檔案的擁有者一定是容器內的 `agent`。`docker compose cp` 保留主機檔案的 uid，只有主機帳號的 uid 剛好是 1000 時，擁有者才會是 `agent`。

## 憑證輪替

此模式不傳入憑證。專用憑證、撤銷、最小權限及核准網路出口的驗收仍為 incomplete。

## 已知限制

- 只支援 linux/amd64（Dockerfile 下載 x86_64 的 binary）。
- apt 套件由 Debian 簽章的套件庫驗證，沒有逐一釘選版本；映像的可重現性以基底 digest 和 release 雜湊為準。
- 離線模式無法登入 Claude Code、存取遠端模型、拉取或推送 Git。
- 環境變數 `GPG_KEY` 來自基底映像，是 Python 發行版簽章金鑰的 ID，不是祕密。

---

<a id="english"></a>

# c-claude isolated environment

Claude Code (`c-claude` in the threat model) works on this repo inside this docker compose environment and cannot see any host file: no home directory, no `~/.ssh`, no host `~/.claude` (login credentials and every project's memory), and none of the untracked files in the working directory. This is how #701 cuts the "private data" leg; `containers/c-claude/compose.yaml` is the evidence for `read_only_data`, verified by `g0_trifecta`'s `container_isolation` (#718).

## Components

| Item | Description |
| --- | --- |
| `containers/c-claude/compose.yaml` | Service `c-claude`. No bind mounts, only three named volumes; no `privileged`, `cap_drop: [ALL]`, `no-new-privileges` |
| `containers/c-claude/bootstrap.sh` | Seeds the checkout, locked Python environment and gitleaks at build time from the specified main commit |
| `containers/c-claude/Dockerfile` | Base image pinned by digest; gh, uv, Node.js, and Claude Code pinned by version and checked against hard-coded SHA-256 values (checked by `validate.py`, #719) |
| `containers/c-claude/managed-settings.json` | Claude Code managed settings; the agent inside the container cannot change them |

| Volume | Mount point | Contents |
| --- | --- | --- |
| `work` | `/work` | The repo (`/work/repo`), Python environment, `gitconfig`, caches |
| `scratch` | `/work/scratch` | Handoffs and scratch files; symlinked to `/work/repo/scratch` and listed in `.git/info/exclude` |
| `claude-home` | `/home/agent/.claude` | Claude Code settings, login state, and memory (`CLAUDE_CONFIG_DIR`; `.claude.json` lives here too) |

Only loopback is available at runtime. Limits are 2 CPUs, 4 GiB and 256 processes or threads. Network access is needed during the build. A main commit mismatch stops the build.

## Requirements

Linux amd64, Docker Engine and Compose v2. Build from a trusted checkout. Do not mount personal data or add .env, Compose overrides or personal credentials.

## Start and enter

```bash
git fetch origin main
rev=$(git rev-parse origin/main)
cd containers/c-claude
export COMPOSE_PROJECT_NAME="offline-$rev"
docker compose -f compose.yaml build --build-arg SEED_REV="$rev"
docker compose -f compose.yaml run --rm c-claude bash
```

Run `bash containers/c-claude/verify.sh` from the repository root for credential-free acceptance. It checks two starts and the absence of IPv4 and IPv6 external routes with fresh volumes, then cleans up.

## Claude Code sandbox

The managed settings enable the Bash sandbox with `failIfUnavailable: false`. Docker's default seccomp profile does not allow creating user namespaces, so bubblewrap cannot start (`bwrap: No permissions to create a new namespace`), and Bash commands in the container run **without** the sandbox; `/status` shows the sandbox is not running. The isolation boundary is the container itself. Do not loosen the container to get the sandbox running: `privileged`, `seccomp:unconfined`, and `cap_add` all make `g0_trifecta` reject the evidence (#701 Q18).

## Updating

Repeat the commands above for a new commit to use fresh volumes. The same name retains the previous checkout and environment. Never reuse volumes containing login state. Save work before removing old volumes.

## Memory and handoffs

The container cannot see the host `~/.claude`. To use this project's memory, copy it once by hand; **review each file first** and copy only files about this repo that contain no secrets or personal data, or you bring the private data back into the container. The project path inside the container is `/work/repo`, so the memory directory is `/home/agent/.claude/projects/-work-repo/memory/`.

```bash
docker compose up -d
docker compose exec -T c-claude mkdir -p /home/agent/.claude/projects/-work-repo/memory
tar -C ~/.claude/projects/<host project dir>/memory -cf - <files to copy…> \
  | docker compose exec -T c-claude tar -C /home/agent/.claude/projects/-work-repo/memory -xf -
```

Third-party skills (the ones listed in `skills-lock.json`) are not baked into the image. To use them, copy them the same tar way into `/home/agent/.claude/skills/`, reviewing the contents first as well.

Handoffs go through GitHub (issue or PR comments) or are copied by hand. To take a file out of `scratch/`:

```bash
docker compose exec -T c-claude tar -C /work/scratch -cf - <file> | tar -C <host dir> -xf -
```

Copying with `exec` and tar always leaves the files owned by `agent` inside the container. `docker compose cp` keeps the host file's uid, so the owner is `agent` only when the host account's uid happens to be 1000.

## Credential rotation

This mode passes no credentials. Dedicated credentials, revocation, least privilege and approved online destinations remain incomplete.

## Known limitations

- linux/amd64 only (the Dockerfile downloads x86_64 binaries).
- apt packages are verified by Debian's signed repository but not pinned one by one; image reproducibility rests on the base digest and the release hashes.
- Offline mode cannot sign in to Claude Code, access remote models, fetch or push Git changes.
- The `GPG_KEY` environment variable comes from the base image; it is the ID of the Python release signing key, not a secret.
