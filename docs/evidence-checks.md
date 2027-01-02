# 審查、發布與供應鏈的本機核對

從受信任 checkout 以 Python 3.11 以上及 requirements-ci.txt 執行。以下命令不啟動受驗程式、不上傳資料、不修改設定。請使用可信的本機目錄與已去敏的檔案，避免使用指向其他目錄的連結。命令不會執行 CI、簽章或授權發布。輸入缺失或無法解析時回傳 2。以下所有時間均須含時區。

## 審查邊界

    python3 -I scripts/review_boundaries.py TRUSTED TARGET --reference-class confidential

第一個目錄提供 .claude/settings.json、config/providers.yaml 及選用的本機覆寫。第二個目錄只提供 docs/threat-model.yaml。參考分級由呼叫者明確指定。輸出為宣告的最高分級、敏感接收者的 kind 或 base_url 變動數，以及相對 scripts 路徑和 /tmp/ 規則在 allow 清單中的序號，從 1 起算。只要宣告較低、端點設定有變動或有上述命令就回傳 1，無差異回傳 0。若資產分級缺件、重複或不在 harness 的分級表內，保留命令位置但回傳 2，不能直接解讀為較低分級。工具只做文字盤點，無法推斷權限比對順序、實際目的地或資料可見範圍。

同一模組的 opinion_gaps 只接收 g4_review.count_opinions 已核對的結果。它依發現與呼叫參照去重，另計現行豁免與未採計筆數。呼叫參照數不能當成獨立模型家族數。簽章及第一輪獨立性使用原有驗證器，測試見 tests/test_g4_review_call_records.py。審查包內容的測試只驗證打包範圍，不代表子代理的檔案系統已隔離。

## 發布輸入

    python3 -I scripts/release_inputs.py expected.json index.json files --at 2027-01-02T01:00:00Z

預期設定由維護者獨立提供。下列為合成範例，時限和工作流程名稱均非正式政策。省略 --at 時採現在時間。

```json
{
  "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "max_age_seconds": 3600,
  "workflows": {"G1":"sample","G3":"sample","G5":"sample","sbom":"sample","findings":"sample"}
}
```

索引為 JSON 陣列，每個種類恰好一筆。每筆含 kind、workflow、commit、created、artifact_id（正整數）和 sha256（解開後單一 JSON 檔的 SHA-256 小寫十六進位）。此格式針對五份獨立產物。多個檔案共用一個封存檔時不可自行編造 ID。固定檔名為 G1.json、G3.json、G5.json、sbom.json 和 findings.json。

索引應由可信收集端依經驗證的工作流程與產物建立，不能由受驗樹自報。先核對下載來源、工作流程執行身分與封存檔摘要，再核對索引與檔案。本工具無法證明索引本身的真實性。閘門需符合 gate-result schema 及完整提交，並核對產生與結束時間。SBOM 需有專案可識別的元件，發現清單需含同一提交並通過基本結構檢查。閘門另用 gate_verdict.finalize 核對最終判定。結果 consistent 只代表輸入符合這些條件。閘門中有 fail 回傳 1，未完成或無法判定回傳 2，其餘回傳 0。仍須依既有流程評估發現、執行發布判定及簽章。

## 鎖檔與 SBOM

    python3 -I scripts/supply_changes.py BEFORE AFTER --sbom old.cdx.json new.cdx.json

預設比對三份 Python requirements 鎖檔與 promptfoo 的 npm 鎖檔。--npm-only 可獨立複核 npm 差異。--sbom 可省略，省略時不評估 SBOM。鎖檔或選定元件有變動回傳 1，相同回傳 0。移除任何 npm 路徑都會列出，由審查者判斷是否符合預期。

Python 依 G1 解析器確認直接宣告、鎖定版本和 SHA-256 清單，再比較直接與間接相依的變化。兩側都存在的套件以 hash_changes 分列新增與移除的摘要。沒有重新下載 wheel，實際檔案另以 --require-hashes 安裝檢查。npm 比對根宣告和每條安裝路徑的完整中繼資料。CycloneDX 依類型、群組、名稱、版本和 purl 摘要比較元件及重複次數，不含時間戳與文件序號。結果不代表套件可達性或弱點解除。
