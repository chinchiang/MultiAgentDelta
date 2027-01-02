# c-claude 隔離環境（#719、#701 切「私有資料」這一腳）：容器看不到主機的任何檔案。
# repo 在容器內從 GitHub 全新 clone 到 named volume；用法見 docs/agents/c-claude-container.md。
#
# 釘選規則（validate.py 以 ci_invariants.dockerfile_pin_problems 檢查）：
#   - 基底映像釘 sha256 digest；
#   - 每個下載的檔案都以寫死的 SHA-256 核對（sha256sum -c），不以 pipe 把網路內容交給直譯器執行。
# 更新版本時，版本號與雜湊一起改，雜湊取自上游 release 的 checksum 檔或 manifest。
# 只支援 linux x86_64（amd64）。

# python:3.11-slim-trixie（2026-12-23）：與 CI 的 setup-python 3.11 同一個小版本系列。
# 不用 Debian bookworm：它的 python3 是 3.11.2（沒有 tarfile 的 filter 參數，3.11.4 起），git 是 2.39
# （沒有 check-attr --source，2.40 起），g1_sbom 的 selftest 都會失敗。
FROM python:3.11-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

# apt 套件由 Debian 簽章的套件庫驗證；版本隨 trixie 的安全更新，不逐一釘選。
# openssh-client 提供 ssh-keygen（G4 呼叫紀錄的簽章與驗證，scripts/vibesec_signing.py）。
# /usr/bin/python3：部分測試把 PATH 限制為 /usr/bin:/bin（與 GitHub runner 相同），映像的 python3 在 /usr/local/bin。
# bubblewrap、socat 供 Claude Code 的 Bash 沙箱使用（能啟用就開，見 managed-settings.json）。
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git openssh-client xz-utils bubblewrap socat \
 && rm -rf /var/lib/apt/lists/* \
 && ln -s /usr/local/bin/python3 /usr/bin/python3

# GitHub CLI：https://github.com/cli/cli/releases 的 gh_<版本>_checksums.txt
ARG GH_VERSION=2.108.0
ARG GH_SHA256=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e
RUN curl -fsSLo /tmp/gh.tgz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" \
 && echo "${GH_SHA256}  /tmp/gh.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gh.tgz -C /tmp \
 && install -m 0755 "/tmp/gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/bin/gh \
 && rm -rf /tmp/gh.tgz "/tmp/gh_${GH_VERSION}_linux_amd64"

# uv（靶場 examples/vulnapp 用）：https://github.com/astral-sh/uv/releases 的 <檔名>.sha256
ARG UV_VERSION=0.14.0
ARG UV_SHA256=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9
RUN curl -fsSLo /tmp/uv.tgz "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz" \
 && echo "${UV_SHA256}  /tmp/uv.tgz" | sha256sum -c - \
 && tar -xzf /tmp/uv.tgz -C /tmp \
 && install -m 0755 /tmp/uv-x86_64-unknown-linux-gnu/uv /tmp/uv-x86_64-unknown-linux-gnu/uvx /usr/local/bin/ \
 && rm -rf /tmp/uv.tgz /tmp/uv-x86_64-unknown-linux-gnu

# Node.js（promptfoo 用）：與 pr-gates.yml 的 setup-node 同版本（#613）；https://nodejs.org/dist/v<版本>/SHASUMS256.txt
ARG NODE_VERSION=24.24.0
ARG NODE_SHA256=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
RUN curl -fsSLo /tmp/node.txz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
 && echo "${NODE_SHA256}  /tmp/node.txz" | sha256sum -c - \
 && tar -xJf /tmp/node.txz -C /usr/local --strip-components=1 --exclude='*/share/doc' --exclude='*/share/man' \
      --exclude='*/CHANGELOG.md' --exclude='*/README.md' --exclude='*/LICENSE' \
 && rm -f /tmp/node.txz

# Claude Code 原生 binary：https://downloads.claude.ai/claude-code-releases/<版本>/manifest.json 的
# platforms.linux-x64.checksum。不用官方的 curl | bash 安裝腳本。自動更新關閉（DISABLE_UPDATES），換版本只改這裡。
ARG CLAUDE_CODE_VERSION=2.1.358
ARG CLAUDE_CODE_SHA256=b4867406bbf4053e627d466a46dde08b509962e4f0cd240deefc08ed440617d5
RUN curl -fsSLo /tmp/claude "https://downloads.claude.ai/claude-code-releases/${CLAUDE_CODE_VERSION}/linux-x64/claude" \
 && echo "${CLAUDE_CODE_SHA256}  /tmp/claude" | sha256sum -c - \
 && install -m 0755 /tmp/claude /usr/local/bin/claude \
 && rm -f /tmp/claude

# 受管設定（managed settings）：root 擁有，容器內的 agent 改不到。
COPY managed-settings.json /etc/claude-code/managed-settings.json
COPY bootstrap.sh /usr/local/bin/c-claude-bootstrap
RUN chmod 0644 /etc/claude-code/managed-settings.json && chmod 0755 /usr/local/bin/c-claude-bootstrap

# 非 root 使用者。named volume 第一次掛上時複製映像內同路徑的擁有者，所以掛載點先建好並交給 agent。
RUN useradd --create-home --uid 1000 --shell /bin/bash agent \
 && mkdir -p /home/agent/.claude /work/scratch \
 && chown -R agent:agent /home/agent/.claude /work

# CLAUDE_CONFIG_DIR：讓 .claude.json 也寫進 ~/.claude 的 volume（預設在家目錄根，重建容器就會遺失）。
# GIT_CONFIG_GLOBAL：git 身分與 gh 的 credential helper 寫在 /work 的 volume，重建容器不遺失。
# XDG_CACHE_HOME：fetch_gitleaks.py 等的快取放在 volume，不必每次重新下載。
ENV CLAUDE_CONFIG_DIR=/home/agent/.claude \
    DISABLE_UPDATES=1 \
    GIT_CONFIG_GLOBAL=/work/gitconfig \
    XDG_CACHE_HOME=/work/.cache \
    PATH=/work/venv/bin:/usr/local/bin:/usr/bin:/bin

USER agent
WORKDIR /work
# 只在建置階段取得同一版主線與工具。執行時由 Docker 在新卷填入初始工作樹。
ARG SEED_REV
RUN /usr/local/bin/c-claude-bootstrap && test -n "$SEED_REV" && test "$(git -C repo rev-parse HEAD)" = "$SEED_REV"
ENV VIBESEC_GITLEAKS=/home/agent/gitleaks
HEALTHCHECK --interval=30s --start-period=10m CMD test -d /work/repo/.git
ENTRYPOINT ["bash", "-ec", "cd /work/repo && exec \"$@\"", "offline"]
CMD ["bash"]
