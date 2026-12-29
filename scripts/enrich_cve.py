#!/usr/bin/env python3
"""VibeSec CVE 富化腳本（#348）：從 Grype／Trivy 輸出收集 CVE，批次查詢 FIRST EPSS 並對應 CISA KEV。

設計原則（AGENTS.md 規則 2、4、7）：
  - EPSS 機率與查詢日（epss_date）、KEV 與日期（kev_date）分欄記錄，絕不與 CVSS 或其他分數混算。
  - 只有明確傳入 --online 時才對 FIRST EPSS 發出 HTTPS 請求（透過 scripts/https_only.py）；
    未傳 --online 時不連線，全部記 epss_status=skipped、總狀態 unavailable（避免未授權外傳專案 CVE 清單）。
  - KEV 沿用 scripts/g1_kev.py 的 load_kev（官網 → 鏡像 → 快取之來源紀錄與新鮮度判斷），不另寫一份；
    KEV 命中的閘門判定仍由 g1_kev.py 負責。
  - 退出碼：0 = 成功寫出富化檔（包含 API 連不上 unavailable、或 0 筆 CVE）；
            2 = 參數錯誤、讀不到指定輸入檔、富化檔寫不出或程式例外；
            selftest 子命令失敗時回 1。
"""
from __future__ import annotations
import argparse
import datetime
import json
import math
import pathlib
import re
import sys
import time
import urllib.parse

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import g1_kev      # noqa: E402  KEV feed 載入與新鮮度判斷只有一份
import https_only  # noqa: E402  共用 HTTPS 傳輸層（只走 HTTPS、驗證憑證、有重試）

FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH_SIZE = 100
USER_AGENT = "vibesec-enrichment/1.0"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def _iso_utc(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).replace(microsecond=0).isoformat()


def collect_cves(paths: list[pathlib.Path]) -> list[str]:
    """從一組 Grype／Trivy 輸出檔抽出排序去重的 CVE 編號。任一檔讀不到時拋出 OSError。"""
    found: set[str] = set()
    for p in paths:
        text = p.read_text(encoding="utf-8", errors="replace")
        found.update(CVE_RE.findall(text))
    return sorted(found)


def parse_epss(response_json, requested_cves: list[str], query_date: str) -> dict[str, dict]:
    """純函式：解析 FIRST EPSS API 回應 → {cve: epss_record}。
    處理字串轉 float、檢查有限數值且在 [0, 1]、缺少的 CVE 標為 not_found（不算失敗）。
    epss_date 固定為查詢日（AGENTS.md 規則 4），API 回報的分數日期另存 epss_score_date。"""
    out: dict[str, dict] = {}
    if not isinstance(response_json, dict) or not isinstance(response_json.get("data"), list):
        for cve in requested_cves:
            out[cve] = {
                "epss": None, "epss_date": None, "epss_score_date": None,
                "epss_status": "error", "epss_status_reason": "EPSS API 回應格式不符（非物件或缺少 data 清單）",
            }
        return out

    rows_by_cve: dict[str, dict] = {}
    for row in response_json["data"]:
        if isinstance(row, dict) and isinstance(row.get("cve"), str):
            rows_by_cve[row["cve"].strip().upper()] = row

    for cve in requested_cves:
        row = rows_by_cve.get(cve.upper())
        if row is None:
            out[cve] = {
                "epss": None, "epss_date": None, "epss_score_date": None,
                "epss_status": "not_found", "epss_status_reason": "FIRST EPSS 查無此 CVE",
            }
            continue
        raw_val = row.get("epss")
        val: float | None = None
        if not isinstance(raw_val, bool) and isinstance(raw_val, (int, float, str)):
            try:
                parsed = float(raw_val)
                if math.isfinite(parsed) and 0.0 <= parsed <= 1.0:
                    val = parsed
            except (TypeError, ValueError):
                val = None
        if val is None:
            out[cve] = {
                "epss": None, "epss_date": None, "epss_score_date": None,
                "epss_status": "error", "epss_status_reason": f"EPSS 分數不合法（須為 0–1 數值，得到 {raw_val!r}）",
            }
            continue
        score_date = row.get("date") if isinstance(row.get("date"), str) and row.get("date").strip() else None
        out[cve] = {
            "epss": val, "epss_date": query_date, "epss_score_date": score_date,
            "epss_status": "ok", "epss_status_reason": None,
        }
    return out


def fetch_epss(cves: list[str], *, online: bool, query_date: str, transport=None,
               batch_size: int = EPSS_BATCH_SIZE, timeout: float = 30.0, retries: int = 2,
               backoff: float = 1.0, sleep=time.sleep) -> dict[str, dict]:
    """批次查詢 FIRST EPSS。未指定 online=True 時不發送任何請求，全部記 skipped。"""
    ordered = sorted(set(cves))
    if not online:
        return {
            cve: {
                "epss": None, "epss_date": None, "epss_score_date": None,
                "epss_status": "skipped", "epss_status_reason": "未允許對外查詢（未指定 --online）",
            }
            for cve in ordered
        }
    if not ordered:
        return {}
    tx = transport if transport is not None else https_only.UrllibHttpsOnly(user_agent=USER_AGENT)
    out: dict[str, dict] = {}
    size = max(1, int(batch_size))
    for i in range(0, len(ordered), size):
        batch = ordered[i:i + size]
        url = f"{FIRST_EPSS_URL}?cve={urllib.parse.quote(','.join(batch), safe=',')}"
        try:
            resp = https_only.get_json(url, timeout=timeout, retries=retries, backoff=backoff,
                                       transport=tx, sleep=sleep)
        except Exception as e:
            why = f"EPSS 查詢失敗：{type(e).__name__}: {e}"
            for cve in batch:
                out[cve] = {
                    "epss": None, "epss_date": None, "epss_score_date": None,
                    "epss_status": "error", "epss_status_reason": why,
                }
            continue
        out.update(parse_epss(resp, batch, query_date))
    return out


def build_enrichment(cves: list[str], kev_set: dict[str, str] | None, epss_records: dict[str, dict], *,
                     online: bool, query_date: str, generated_at: str | None = None,
                     kev_checked_at: str | None = None, kev_catalog_released: str | None = None,
                     kev_source: str | None = None, kev_status_reason: str | None = None) -> dict:
    """純函式：組出富化文件（每筆 CVE 紀錄與總狀態 complete / partial / unavailable）。
    not_found 不算失敗；KEV feed 不可用時 kev/kev_date/kev_checked_at 為 null（未知，不是 false）。"""
    ordered = sorted(set(cves))
    entries: dict[str, dict] = {}
    for cve in ordered:
        er = epss_records.get(cve) or {
            "epss": None, "epss_date": None, "epss_score_date": None,
            "epss_status": "skipped" if not online else "error",
            "epss_status_reason": "未允許對外查詢（未指定 --online）" if not online else "缺少 EPSS 查詢紀錄",
        }
        entries[cve] = {
            "epss": er["epss"],
            "epss_date": er["epss_date"],
            "epss_score_date": er["epss_score_date"],
            "epss_status": er["epss_status"],
            "epss_status_reason": er["epss_status_reason"],
            "kev": (cve in kev_set) if kev_set is not None else None,
            "kev_date": kev_set.get(cve) if kev_set is not None else None,
            "kev_checked_at": kev_checked_at if kev_set is not None else None,
            "kev_catalog_released": kev_catalog_released if kev_set is not None else None,
            "kev_source": kev_source if kev_set is not None else None,
            "kev_status_reason": kev_status_reason,
        }

    if not online:
        status = "unavailable"
        status_reason: str | None = "未允許對外查詢（未指定 --online）"
    elif not ordered:
        status = "complete"
        status_reason = None
    else:
        ok_count = sum(1 for c in ordered if entries[c]["epss_status"] in ("ok", "not_found"))
        err_count = sum(1 for c in ordered if entries[c]["epss_status"] == "error")
        if ok_count == len(ordered):
            status = "complete"
            status_reason = None
        elif ok_count == 0:
            status = "unavailable"
            status_reason = f"EPSS 全部查詢失敗（{err_count}/{len(ordered)} 筆 error）"
        else:
            status = "partial"
            status_reason = f"部分 EPSS 查詢失敗（{err_count}/{len(ordered)} 筆 error）"

    if kev_set is None and ordered and kev_status_reason:
        status_reason = f"{status_reason}；{kev_status_reason}" if status_reason else kev_status_reason
        if status == "complete":
            status = "partial"

    return {
        "schema_version": "1.0",
        "generated_at": generated_at or (query_date + "T00:00:00+00:00"),
        "query_date": query_date,
        "online": bool(online),
        "status": status,
        "status_reason": status_reason,
        "cve_count": len(ordered),
        "kev_available": kev_set is not None,
        "kev_status_reason": kev_status_reason,
        "cves": entries,
    }


def _load_kev_state(kev_feed: pathlib.Path | None, kev_source_path: pathlib.Path | None,
                    now: datetime.datetime) -> tuple[dict[str, str] | None, str | None, str | None, str | None, str | None]:
    """沿用 g1_kev.load_kev 讀取 KEV feed 與來源紀錄 → (kev_set, checked_at, released, source, status_reason)。"""
    if kev_feed is None:
        return None, None, None, None, "未提供 --kev-feed"
    kev_src: dict
    if kev_source_path is not None:
        try:
            kev_src = json.loads(kev_source_path.read_text(encoding="utf-8"))
        except Exception as e:
            kev_src = {"status": "unknown", "status_reason": f"KEV 來源紀錄無法讀取：{type(e).__name__}"}
    else:
        kev_src = {"status": "fetched", "source": "local"}
    try:
        if kev_src.get("status") not in ("fetched", "cached"):
            raise ValueError(kev_src.get("status_reason") or "KEV feed 未取得")
        kev_set, released = g1_kev.load_kev(kev_feed, kev_src)
        return kev_set, _iso_utc(now), released, kev_src.get("source"), None
    except Exception as e:
        return None, None, None, None, f"KEV 未知：{type(e).__name__}: {e}"


def format_summary_note(doc: dict) -> str:
    """總狀態非 complete 時給 GitHub Step Summary 的提醒文字；complete 時回傳空字串。"""
    st = doc.get("status")
    if st == "complete":
        return ""
    why = doc.get("status_reason") or "原因未明"
    return f"> **EPSS / KEV 富化未完整（`{st}`，共 {doc.get('cve_count', 0)} 筆 CVE）**：{why}\n"


def selftest() -> list[str]:
    fails: list[str] = []
    # 1. parse_epss：合法數值、not_found、超出範圍、非數字
    parsed = parse_epss(
        {"data": [
            {"cve": "CVE-2026-0001", "epss": "0.425", "date": "2026-12-28"},
            {"cve": "CVE-2026-0002", "epss": "1.5", "date": "2026-12-28"},
            {"cve": "CVE-2026-0003", "epss": "abc", "date": "2026-12-28"},
        ]},
        ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"],
        "2026-12-29",
    )
    if parsed["CVE-2026-0001"]["epss"] != 0.425 or parsed["CVE-2026-0001"]["epss_date"] != "2026-12-29" \
            or parsed["CVE-2026-0001"]["epss_score_date"] != "2026-12-28" or parsed["CVE-2026-0001"]["epss_status"] != "ok":
        fails.append(f"parse_epss 合法值異常：{parsed['CVE-2026-0001']}")
    if parsed["CVE-2026-0002"]["epss_status"] != "error" or parsed["CVE-2026-0002"]["epss"] is not None:
        fails.append(f"parse_epss 超出 0–1 應為 error：{parsed['CVE-2026-0002']}")
    if parsed["CVE-2026-0003"]["epss_status"] != "error":
        fails.append(f"parse_epss 非數字應為 error：{parsed['CVE-2026-0003']}")
    if parsed["CVE-2026-0004"]["epss_status"] != "not_found":
        fails.append(f"parse_epss 缺席 CVE 應為 not_found：{parsed['CVE-2026-0004']}")

    # 2. 未帶 --online 不觸碰 transport，全部 skipped，總狀態 unavailable
    calls = []

    class BoomTx:
        def get(self, url, timeout):
            calls.append(url)
            raise AssertionError("離線不應發出請求")

    off = fetch_epss(["CVE-2026-0001"], online=False, query_date="2026-12-29", transport=BoomTx())
    doc_off = build_enrichment(["CVE-2026-0001"], {"CVE-2026-0001": "2026-01-01"}, off, online=False,
                               query_date="2026-12-29", kev_checked_at="2026-12-29T00:00:00+00:00")
    if calls or doc_off["status"] != "unavailable" or doc_off["cves"]["CVE-2026-0001"]["epss_status"] != "skipped":
        fails.append(f"離線模式異常：{doc_off}")

    # 3. 批次查詢：一批失敗、另一批成功 → partial；not_found 不算失敗 → complete
    class SplitTx:
        def get(self, url, timeout):
            if "CVE-2026-0002" in url:
                raise OSError("network down")
            return json.dumps({"data": [{"cve": "CVE-2026-0001", "epss": "0.1", "date": "2026-12-28"}]}).encode()

    ep = fetch_epss(["CVE-2026-0001", "CVE-2026-0002"], online=True, query_date="2026-12-29",
                    transport=SplitTx(), batch_size=1, retries=0, sleep=lambda _: None)
    doc_part = build_enrichment(["CVE-2026-0001", "CVE-2026-0002"], {}, ep, online=True,
                                query_date="2026-12-29", kev_checked_at="2026-12-29T00:00:00+00:00")
    if doc_part["status"] != "partial" or doc_part["cves"]["CVE-2026-0001"]["epss_status"] != "ok" \
            or doc_part["cves"]["CVE-2026-0002"]["epss_status"] != "error":
        fails.append(f"部分批次失敗應為 partial：{doc_part}")
    return fails


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0

    ap = argparse.ArgumentParser(description="VibeSec EPSS／KEV CVE 富化（#348）", allow_abbrev=False)
    ap.add_argument("--input", action="append", default=[], help="必填輸入檔（Grype／Trivy JSON 或 SARIF；任一讀不到 → exit 2）")
    ap.add_argument("--optional-input", action="append", default=[], help="選填輸入檔（不存在時略過；存在但讀不到 → exit 2）")
    ap.add_argument("--kev-feed", help="CISA KEV feed JSON 路徑")
    ap.add_argument("--kev-source", help="fetch_kev.py 寫出的來源紀錄 JSON 路徑")
    ap.add_argument("--out", required=True, help="輸出 enrichment JSON 路徑")
    ap.add_argument("--summary-out", help="總狀態非 complete 時附加提醒的 Markdown 檔路徑")
    ap.add_argument("--online", action="store_true", help="明確允許對 FIRST EPSS API 發出 HTTPS 查詢（預設關閉 → skipped）")
    ap.add_argument("--batch-size", type=int, default=EPSS_BATCH_SIZE)
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0

    if not a.input and not a.optional_input:
        print("enrich_cve：至少須提供一個 --input 或 --optional-input", file=sys.stderr)
        return 2

    paths: list[pathlib.Path] = []
    for raw in a.input:
        p = pathlib.Path(raw)
        if not p.is_file():
            print(f"enrich_cve：找不到輸入檔 {raw}", file=sys.stderr)
            return 2
        paths.append(p)
    for raw in a.optional_input:
        p = pathlib.Path(raw)
        if p.exists():
            if not p.is_file():
                print(f"enrich_cve：選填輸入不是檔案 {raw}", file=sys.stderr)
                return 2
            paths.append(p)

    try:
        cves = collect_cves(paths)
    except OSError as e:
        print(f"enrich_cve：讀取輸入失敗（{type(e).__name__}: {e}）", file=sys.stderr)
        return 2

    now = datetime.datetime.now(datetime.timezone.utc)
    query_date = now.date().isoformat()
    kev_set, kev_checked_at, kev_released, kev_source, kev_reason = _load_kev_state(
        pathlib.Path(a.kev_feed) if a.kev_feed else None,
        pathlib.Path(a.kev_source) if a.kev_source else None,
        now,
    )
    epss_records = fetch_epss(cves, online=a.online, query_date=query_date, batch_size=a.batch_size)
    doc = build_enrichment(
        cves, kev_set, epss_records, online=a.online, query_date=query_date,
        generated_at=_iso_utc(now), kev_checked_at=kev_checked_at,
        kev_catalog_released=kev_released, kev_source=kev_source, kev_status_reason=kev_reason,
    )
    try:
        out_path = pathlib.Path(a.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if a.summary_out:
            note = format_summary_note(doc)
            if note:
                sp = pathlib.Path(a.summary_out)
                sp.parent.mkdir(parents=True, exist_ok=True)
                with sp.open("a", encoding="utf-8") as fh:
                    fh.write(note)
    except OSError as e:
        print(f"enrich_cve：寫檔失敗（{type(e).__name__}: {e}）", file=sys.stderr)
        return 2

    print(f"enrich_cve：寫出 {a.out}（{doc['cve_count']} 筆 CVE，狀態 {doc['status']}）"
          + (f"：{doc['status_reason']}" if doc["status_reason"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
