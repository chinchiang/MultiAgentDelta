# 選用的公開版本查詢

原本的 `containers/c-claude/compose.yaml` 維持完全離線，不會掛載通道。本目錄另建專案，Agent 仍只有 lo 介面，無主機目錄、Docker socket 或外部網卡。僅 broker 使用預設橋接網路，啟動時直接向 api.github.com 讀一次本倉庫 main 的 SHA。TLS 憑證、狀態碼、回應長度與格式任一不符合就停止。沒有重新導向、代理或授權標頭。

使用受信任工作樹且先同步 origin/main。執行 `bash containers/agent-egress/verify.sh` 會建置映像、測試通道和停機拒絕行為，最後清除該次專案。需 Linux Docker 及 docker-compose。手動使用時，從本目錄以新專案建置並先啟動 broker，讓它初始化通道卷。

```bash
export COMPOSE_PROJECT_NAME="revision-$(date +%s)"
docker-compose build --build-arg SEED_REV="$(git rev-parse origin/main)" agent
docker-compose build broker
docker-compose up -d --wait broker
docker-compose run --rm --no-deps agent
docker-compose down --volumes --rmi local
```

容器內可用 Python 的 AF_UNIX、SOCK_SEQPACKET 連線至 /run/vibesec/revision.sock，送出四個位元組 `main`。每次連線僅回傳啟動時的版本或 denied。公開版本僅作提示，不是可執行內容或合併證據。禁止掛入個人或專用憑證。這個設計信任 broker 映像與 Docker 主機，未對遭入侵的 broker 施加主機防火牆限制，也不提供任意網址、模型 API 或 git push 功能。
