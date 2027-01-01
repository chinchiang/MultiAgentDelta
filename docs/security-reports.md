# 資安複核用的唯讀報告

以受信任主線的 Python 3.11 以上環境及 requirements-ci.txt 執行。只讀取已核對來源、無祕密的本機輸入。以下命令不查網路、不改閘門、不寫入基準。退出碼 0 代表產生清單或兩份輸入相同，1 代表有差異，資料缺失或格式錯誤回傳 2。相同的兩份資料仍可能同時含有未實測項目。任何報告都不能當作閘門通過證明。

## 評測

    python3 -I scripts/eval_delta.py main.json branch.json

在同一台機器以相同參數分別產生兩份完整評測。先依 [工作流程](agents/workflow.md) 執行原有逐欄比對，再用本報告說明差異。主線案例須與執行工具所在的案例目錄一致。偵測案例以預期規則與命中清單核對判定，改善、退步、覆蓋流失、恢復及其他欄位差異分列。整合案例只比較已記錄的狀態，無法重建閘門證據。新增案例只計數，缺少既有案例記 incomplete。改善也保留差異退出碼。執行器改變時應先排除環境差異。

## 相依與警報

    python3 -I scripts/dependency_inventory.py .
    python3 -I scripts/security_delta.py before.json after.json
    python3 -I scripts/cooldown_report.py versions.json --at 2027-01-02T00:00:00+08:00

清單涵蓋三份 Python requirements 鎖檔、靶場 uv.lock 及 promptfoo 的 package-lock.json，亦可在根目錄參數後列出其中幾份相對路徑。依 G1 解析器去重，直接相依依序取自對應 .in、project.dependencies 和 npm 鎖檔根宣告。不含靶場的建置工具。目前只支援此專案的 npm 精確版本及靶場的名稱、extras 或精確版本。清單無法證明套件已安裝、可達或無漏洞。

警報輸入是同一 repo 兩次完整分頁取回的開啟中警報 JSON 陣列。每筆只使用 manifest、name、advisory、severity 和選填的 fixed。前面三欄合併為唯一鍵。請先確認 API 成功、篩選範圍一致及總數正確，工具無法辨識截斷或錯誤篩選的快照。消失的警報仍須核實關閉原因。

版本輸入是 JSON 陣列，每筆含 name、version、published 三個字串，發布時間取自官方登錄站。同一套件可列多個候選版本。時間須含時區，預設以現在時間查詢，輸出 UTC。elapsed 只表示已滿現行 G1 冷卻天數，仍須驗證上游約束、雜湊、可安裝性及 CI。
