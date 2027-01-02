# 離線演練審查與發布證據

在受信任樹執行。這些命令不傳送資料、不改動政策、不簽章。退出碼 0 表示本次核對一致，1 表示有差異、待複核或有失敗閘門，2 表示證據不足。三者都不授權發布。

## 分級差異

```bash
python3 -I scripts/evidence_rehearsal.py classes "$TRUSTED" "$TARGET"
```

從兩棵樹各讀威脅模型，依現行 harness 分級順序比較最高分級。僅從受信任樹讀 provider 和命令權限。若任一樹出現未知值，例如 secret，結果為 incomplete。不得將預設值視為核准。另以 [審查邊界盤點](evidence-checks.md) 檢視敏感端點及命令位置。只保留行號或計數，不複製端點、憑證或原始審查包。

## 解析差異

```bash
python3 -I scripts/evidence_rehearsal.py parser original.json diagnostic.json
```

使用同版 Semgrep、相同路徑及規則，輸入兩份含計時的 JSON。原檔有語法錯誤時，即使診斷副本可解析，仍回報 incomplete。計數涵蓋受影響路徑全部規則及重複計時列，不能換算為規則覆蓋率。保留原檔及規則集雜湊，診斷副本只用於定位工具問題。

## 發布輸入

```bash
python3 -I scripts/evidence_rehearsal.py release expected.json index.json files "$LOCAL_REPO"
```

沿用 [五份檔案與獨立索引](evidence-checks.md)。另由受信任操作者取得下列輸入，不能從受驗樹或同一份待驗 ZIP 產生信任依據。

- expected 增加 repository（owner/repo）。workflows 值為核准的 workflow 路徑。使用經核准的本機 Git 倉庫，含指定完整提交。
- 索引每列增加整數 run_id、GitHub 工作流程執行紀錄 run 與產物紀錄 source。run 需要 id、repository.full_name、path、head_sha、status、conclusion。source 需要 id、workflow_run.id、workflow_run.head_sha、created_at、expires_at、expired、digest。created 與 created_at 須為同一時刻。
- files 另放 G1.zip、G3.zip、G5.zip、sbom.zip、findings.zip。每份壓縮檔根目錄只允許一個同名 JSON 成員。來源摘要核對 ZIP，獨立索引的 sha256 核對 JSON。工作流程未成功、時間無效、缺任一檔案或 SBOM 未涵蓋指定提交的鎖定版本皆不得據以發布。

這是限定格式的演練。無法自行驗證 API 快照取得途徑或列舉完整性。取得快照時另用 artifact_guard 核對同名重複與總數，並記錄提交、執行 ID、產物 ID、摘要及取證時間。若來源不明、欄位不符或重跑後 ID 改變，隔離該份資料，重新取得同一提交的全部證據。不得把舊結果移到新提交，不得沿用過期的核對結果。

## 本機補充驗證

- 在已審查的乾淨工作樹執行 `bash containers/c-claude/verify.sh`。需要 Docker、Compose、公開網路及建置空間。使用隨機專案與空憑證，驗兩次啟動、映像、權限、三個具名卷與清理。容器會取得遠端主分支，兩次印出的提交應與預期一致。結果不授予 G0 例外。
- `python3 -I scripts/dependency_inventory.py . --alerts alerts.json --sbom bom.json` 使用 security_delta 的正規化警報與 CycloneDX 快照。按清單與名稱列出所有候選版本，只核對鎖定項目是否收錄，不推定每個版本受影響或已安裝。
- `python3 -I scripts/review_boundaries.py . . --reference-class confidential` 逐級統計本機覆寫對傳送資格的影響，不傳送內容。回傳 1 需複核，2 為證據不足。僅對已核對模型及呼叫的 count_opinions 結果使用 family_gaps，計算缺少兩個不同外部 provider、家族及獨立首輪參照的發現數。工具無法證明模型權重來源或審查者之間沒有交換結論。
