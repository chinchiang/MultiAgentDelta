[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# c-claude 隔離環境

Claude Code（威脅模型的 `c-claude`）在這個 docker compose 環境裡處理本 repo，看不到主機的任何檔案：沒有家目錄、`~/.ssh`、主機的 `~/.claude`（登入憑證與所有專案的 memory），也沒有工作目錄裡不進版控的檔案。這是 #701 切「私有資料」這一腳的作法；`containers/c-claude/compose.yaml` 是 `read_only_data` 的證據，由 `g0_trifecta` 的 `container_isolation` 驗證（#718）。

## 組成

| 項目 | 說明 |
| --- | --- |
| `containers/c-claude/compose.yaml` | service `c-claude`。沒有 bind mount，只用三個 named volume；不設 `privileged`、`cap_drop: [ALL]`、`no-new-privileges` |
| `containers/c-claude/Dockerfile` | 基底映像釘 digest；gh、uv、Node.js、Claude Code 都釘版本，以寫死的 SHA-256 核對（`validate.py` 檢查，#719） |
| `containers/c-claude/bootstrap.sh` | 進入點：第一次啟動時從 GitHub clone repo，以 `requirements-ci.txt`（`--require-hashes`）建立 Python 環境 |
| `containers/c-claude/managed-settings.json` | Claude Code 的受管設定，容器內的 agent 改不到 |

| volume | 掛載點 | 內容 |
| --- | --- | --- |
| `work` | `/work` | repo（`/work/repo`）、Python 環境、`gitconfig`、快取 |
| `scratch` | `/work/scratch` | 交接檔與暫存檔；以 symlink 接到 `/work/repo/scratch`，已寫進 `.git/info/exclude` |
| `claude-home` | `/home/agent/.claude` | Claude Code 的設定、登入狀態、memory（`CLAUDE_CONFIG_DIR`，`.claude.json` 也在這裡） |

每次啟動需連網，進入點會另行淺層複製固定 GitHub 來源的 main，從同一提交取得鎖定檔、nightly 設定與下載腳本。取得失敗就停止，保留的工作樹即使停在 PR 分支也不會用來安裝或下載。進入點執行 `python3 -I scripts/fetch_gitleaks.py`，依 nightly 的釘選版本下載並核對雜湊（快取在 `work` volume，第二次起不再下載），路徑設進 `VIBESEC_GITLEAKS`；Python 套件從 `requirements-ci.txt` 安裝到 `/work/venv`。

## 需求

- Linux x86_64（amd64）主機，Docker Engine 與 compose v2（`docker compose version`）。
- 兩把憑證，只從主機的環境變數傳入，不寫進任何檔案：
  - `GH_TOKEN`：只限本 repo、30 天到期的 fine-grained PAT（#720）；
  - `ANTHROPIC_API_KEY`：設了月度花費上限的專用 API key（#720）。

compose 只接受允許清單上的環境變數名稱（`config/g0/leg-cuts.yaml` 的 `env_allowlist`），值不寫在 compose 裡。**不要**在 `containers/c-claude/` 放 `.env` 或 `compose.override.yaml`：docker compose 會自動讀取它們，`g0_trifecta` 也會因此不採信這份證據。

## 啟動與進入

```bash
cd containers/c-claude
docker compose build
read -rs GH_TOKEN && export GH_TOKEN                   # 貼上 PAT，不會顯示、不進 shell 歷史
read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY
docker compose run --rm c-claude                       # 進入 /work/repo 的 bash
claude                                                 # 在容器內啟動 Claude Code
```

- 第一次啟動會 clone repo、建立 Python 環境，需要幾分鐘；之後 volume 保留，不再重做。
- `run --rm` 每次都建立新的容器，volume 保留。要同時開好幾個 shell，改用 `docker compose up -d`，再以 `docker compose exec -w /work/repo c-claude bash` 進入（`exec` 不經過進入點，要自己指定目錄），用完 `docker compose down`（不加 `-v`）。
- 互動模式下第一次使用 `ANTHROPIC_API_KEY` 時，Claude Code 會詢問是否採用這把 key；選擇記錄在 `claude-home` volume。
- 在容器內執行 `python3 -I scripts/validate.py`，結果應與 CI 的 repo-validate 相同（2027-01-01 實測：通過 609、警告 3、錯誤 0）。

## Claude Code 的沙箱

受管設定開啟 Bash 沙箱，並設 `failIfUnavailable: false`。Docker 預設的 seccomp 不允許建立 user namespace，bubblewrap 無法啟動（`bwrap: No permissions to create a new namespace`），所以容器內的 Bash 指令**不經沙箱**執行，`/status` 會顯示沙箱沒有運作。隔離邊界是容器本身。不要為了讓沙箱啟動而放寬容器：`privileged`、`seccomp:unconfined`、`cap_add` 都會讓 `g0_trifecta` 不採信這份證據（#701 Q18）。

## 更新

- 建置時只送出 Dockerfile、bootstrap.sh 與 managed-settings.json。初始化時不把操作憑證匯出給下載程序。設定 Git 時 gh 只接收 GH_TOKEN，最後指定的指令仍能使用傳入的憑證。
- **映像**：版本與雜湊寫在 `Dockerfile` 的 `ARG`，更新時兩者一起改，雜湊取自上游 release 的 checksum 檔或 manifest（Claude Code 是 `https://downloads.claude.ai/claude-code-releases/<版本>/manifest.json` 的 `platforms.linux-x64.checksum`），經 PR 合併。主機上以 `docker compose build --no-cache` 重建，apt 套件的安全更新也會一起進來。Claude Code 的自動更新已關閉（`DISABLE_UPDATES`）。
- **repo**：在容器內照常 `git pull`／開分支。main 的 `requirements-ci.txt` 改變時，下次啟動會自動重建 Python 環境。
- **重來**：`docker compose down -v` 會刪掉三個 volume，包含 Claude Code 的登入狀態與 memory，以及還沒推送的分支，執行前先確認。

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

兩把憑證都不寫進 volume：`gh auth setup-git` 只在 `/work/gitconfig` 寫入 credential helper，token 每次都從環境變數讀取。所以輪替時：

1. 建立新的 PAT（或 API key），設定與舊的相同（#720）；
2. 下次啟動時傳入新的值；已經在執行的容器要重新啟動，才會讀到新的值；
3. 撤銷舊的 PAT（或 API key）。

PAT 30 天到期；到期後容器內的 `gh`、`git push` 會回報認證失敗。

## 已知限制

- 只支援 linux/amd64（Dockerfile 下載 x86_64 的 binary）。
- apt 套件由 Debian 簽章的套件庫驗證，沒有逐一釘選版本；映像的可重現性以基底 digest 和 release 雜湊為準。
- 不限制對外連線（#701 Q5 決定不以切斷對外通訊為切腳）；要做縱深防禦，另開 issue。
- 環境變數 `GPG_KEY` 來自基底映像，是 Python 發行版簽章金鑰的 ID，不是祕密。

---

<a id="english"></a>

# c-claude isolated environment

Claude Code (`c-claude` in the threat model) works on this repo inside this docker compose environment and cannot see any host file: no home directory, no `~/.ssh`, no host `~/.claude` (login credentials and every project's memory), and none of the untracked files in the working directory. This is how #701 cuts the "private data" leg; `containers/c-claude/compose.yaml` is the evidence for `read_only_data`, verified by `g0_trifecta`'s `container_isolation` (#718).

## Components

| Item | Description |
| --- | --- |
| `containers/c-claude/compose.yaml` | Service `c-claude`. No bind mounts, only three named volumes; no `privileged`, `cap_drop: [ALL]`, `no-new-privileges` |
| `containers/c-claude/Dockerfile` | Base image pinned by digest; gh, uv, Node.js, and Claude Code pinned by version and checked against hard-coded SHA-256 values (checked by `validate.py`, #719) |
| `containers/c-claude/bootstrap.sh` | Entry point: on first start, clones the repo from GitHub and builds the Python environment from `requirements-ci.txt` (`--require-hashes`) |
| `containers/c-claude/managed-settings.json` | Claude Code managed settings; the agent inside the container cannot change them |

| Volume | Mount point | Contents |
| --- | --- | --- |
| `work` | `/work` | The repo (`/work/repo`), Python environment, `gitconfig`, caches |
| `scratch` | `/work/scratch` | Handoffs and scratch files; symlinked to `/work/repo/scratch` and listed in `.git/info/exclude` |
| `claude-home` | `/home/agent/.claude` | Claude Code settings, login state, and memory (`CLAUDE_CONFIG_DIR`; `.claude.json` lives here too) |

Every start requires network access. The entry point uses a separate shallow clone of main from the fixed GitHub URL. It reads the lockfile, nightly workflow and download script from the same commit, even when the persistent checkout is on a PR branch. Startup stops if retrieval fails. The entry point runs `python3 -I scripts/fetch_gitleaks.py`, which downloads the version pinned in nightly and checks its hash (cached in the `work` volume, so later starts skip the download), and sets its path in `VIBESEC_GITLEAKS`; the Python packages are installed from `requirements-ci.txt` into `/work/venv`.

## Requirements

- A Linux x86_64 (amd64) host with Docker Engine and compose v2 (`docker compose version`).
- Two credentials, passed in only through host environment variables and never written to any file:
  - `GH_TOKEN`: a fine-grained PAT limited to this repo, expiring after 30 days (#720);
  - `ANTHROPIC_API_KEY`: a dedicated API key with a monthly spend limit (#720).

compose accepts only environment variable names on the allowlist (`env_allowlist` in `config/g0/leg-cuts.yaml`), and the values are not written in compose. Do **not** put a `.env` or `compose.override.yaml` in `containers/c-claude/`: docker compose reads them automatically, and `g0_trifecta` then rejects the evidence.

## Start and enter

```bash
cd containers/c-claude
docker compose build
read -rs GH_TOKEN && export GH_TOKEN                   # paste the PAT; not echoed, not in shell history
read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY
docker compose run --rm c-claude                       # bash in /work/repo
claude                                                 # start Claude Code inside the container
```

- The first start clones the repo and builds the Python environment, which takes a few minutes; the volumes persist, so later starts skip this.
- `run --rm` creates a new container each time; the volumes persist. To open several shells at once, use `docker compose up -d`, enter with `docker compose exec -w /work/repo c-claude bash` (`exec` skips the entry point, so give the directory yourself), and finish with `docker compose down` (without `-v`).
- In interactive mode, the first time `ANTHROPIC_API_KEY` is used, Claude Code asks whether to use the key; the choice is stored in the `claude-home` volume.
- Inside the container, `python3 -I scripts/validate.py` should match CI's repo-validate (measured 2027-01-01: 609 passed, 3 warnings, 0 errors).

## Claude Code sandbox

The managed settings enable the Bash sandbox with `failIfUnavailable: false`. Docker's default seccomp profile does not allow creating user namespaces, so bubblewrap cannot start (`bwrap: No permissions to create a new namespace`), and Bash commands in the container run **without** the sandbox; `/status` shows the sandbox is not running. The isolation boundary is the container itself. Do not loosen the container to get the sandbox running: `privileged`, `seccomp:unconfined`, and `cap_add` all make `g0_trifecta` reject the evidence (#701 Q18).

## Updating

- Build inputs are limited to Dockerfile, bootstrap.sh and managed-settings.json. Startup downloads do not inherit the operating credentials. Git setup receives only GH_TOKEN. The final command receives the supplied credentials.
- **Image**: versions and hashes are `ARG`s in the `Dockerfile`; change both together, taking the hash from the upstream release's checksum file or manifest (for Claude Code, `platforms.linux-x64.checksum` in `https://downloads.claude.ai/claude-code-releases/<version>/manifest.json`), and merge through a PR. On the host, rebuild with `docker compose build --no-cache`, which also picks up apt security updates. Claude Code auto-updates are disabled (`DISABLE_UPDATES`).
- **Repo**: `git pull` and branch inside the container as usual. When `requirements-ci.txt` changes on main, the next start rebuilds the Python environment automatically.
- **Starting over**: `docker compose down -v` deletes all three volumes, including Claude Code's login state and memory and any unpushed branches; check before running it.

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

Neither credential is written to a volume: `gh auth setup-git` writes only a credential helper to `/work/gitconfig`, and the token is read from the environment every time. To rotate:

1. Create a new PAT (or API key) with the same settings as the old one (#720);
2. Pass the new value at the next start; a container that is already running must be restarted to read it;
3. Revoke the old PAT (or API key).

The PAT expires after 30 days; after that, `gh` and `git push` in the container report an authentication failure.

## Known limitations

- linux/amd64 only (the Dockerfile downloads x86_64 binaries).
- apt packages are verified by Debian's signed repository but not pinned one by one; image reproducibility rests on the base digest and the release hashes.
- Outbound connections are not restricted (#701 Q5 decided not to cut the external-communication leg); open a separate issue for defense in depth.
- The `GPG_KEY` environment variable comes from the base image; it is the ID of the Python release signing key, not a secret.
