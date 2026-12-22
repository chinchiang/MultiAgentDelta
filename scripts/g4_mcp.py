#!/usr/bin/env python3
"""G4 mcp_resource_indicator（VS-G4-MCP-RESOURCE-INDICATOR，docs/05 §7）的單檔啟發式靜態檢查。

由 scripts/g4_static.py（G4 靜態檢查）呼叫；CI（受信任樹的 _trusted/scripts/g4_static.py）、scripts/g4_access.py（本機／harness 版）
與 scripts/run_evals.py（G4 評測）都執行同一支 g4_static.py。MCP 程式碼或設定的判定範圍與樣式（MCP_CTX、MCP_EXTS、MCP_SKIP）
在 scripts/agent_signals.py（#379）。只用標準函式庫：CI 的靜態步驟在安裝 PyYAML／jsonschema 之前執行，
不能 import g4_access（它載入 g4_review，缺套件時直接結束）。

範圍內（MCP_EXTS、不在 MCP_SKIP）讀不到的檔案與 symlink（不跟隨）記為無法評估：沒有命中時控制記 untested，
有命中時照樣 fail 並在原因寫出（沒看到內容不等於沒有 MCP，AGENTS.md 規則 2；#384）。目錄名剛好符合副檔名者略過。

用法：python3 scripts/g4_mcp.py selftest
"""
from __future__ import annotations
import contextlib, pathlib, re, sys, tempfile

# mcp_resource_indicator（docs/05 §7）：MCP client 要 Token 時帶 resource=<MCP server URI>（RFC 8707），server 驗 aud 等於自己。
# 啟發式、只看單一檔案：檔案是 MCP 程式碼或設定（mcp SDK import、mcpServers），同檔案有 OAuth／Token 驗證脈絡，
# 但看不到 resource／audience 綁定，或明確關掉 aud 驗證 → vibesec.g4.mcp-missing-resource-indicator（tier 取自 blocking-policy）。
# 綁定做在其他檔案（共用 auth 模組、gateway）時會誤報；同檔案有 resource 字樣也不代表 server 真的驗 aud、沒有 token passthrough——
# 這兩者交 LLM 審查（VS-G4-LLM-REVIEW）。樣式刻意只認 import 行與設定鍵這類結構：本檔的 regex 原文不會讓本 repo 命中自己。
MCP_RULE, MCP_CONTROL = "vibesec.g4.mcp-missing-resource-indicator", "VS-G4-MCP-RESOURCE-INDICATOR"
# MCP 程式碼或設定的判定範圍與樣式：在 scripts/agent_signals.py（#379；G0 的交叉核對 #380 會用同一份）
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # 以 -I 單獨執行時，腳本目錄不在 sys.path
from agent_signals import G4_SKIP, MCP_CTX, MCP_EXTS, TRUSTED_DIR, is_trusted_copy  # noqa: E402
OAUTH_CTX = re.compile(r'oauth|authorization_endpoint|token_endpoint|grant_type|client_credentials|authorization_code|'
                       r'\bTokenVerifier\b|\bAuthSettings\b|\bverify_token\b|jwt\.(?:decode|verify)\b|\bjwtVerify\b|access_token|\bBearer\b', re.I)
AUD_BIND = re.compile(r'\bresource\s*=\s*["\'\w]|["\']resource["\']\s*:|\bresource\s*:\s*(?![\s{\[])|\bresource_(?:server_)?url\b|'
                      r'\bresource(?:Server)?Url\b|\baudience\s*[=:]|["\']aud(?:ience)?["\']|\.aud\b|\bexpected_aud\w*')
AUD_OFF = re.compile(r'["\']?verify_aud["\']?\s*[:=]\s*(?:False|false|0)\b|\bignoreAudience\s*:\s*true')


def mcp_resource_check(root: pathlib.Path) -> tuple[list[tuple[str, int, str]], dict]:
    """掃 root 下的 MCP 程式碼／設定。回傳 ([(路徑, 行號, 訊息)], VS-G4-MCP-RESOURCE-INDICATOR 的 coverage)。"""
    hits, mcp_files, oauth_files = [], 0, 0
    unassessed: list[str] = []   # 沒看到內容的候選檔（路徑與原因）：不得當成「沒有 MCP」（AGENTS.md 規則 2，#384）
    trusted = is_trusted_copy(root)   # 只有受信任副本本身的 _trusted/ 略過（#327）
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root).as_posix()
        if not rel.endswith(MCP_EXTS) or rel.startswith(G4_SKIP) or "/node_modules/" in rel \
                or (trusted and rel.startswith(TRUSTED_DIR + "/")):
            continue
        if f.is_symlink():   # 不跟隨（可能指向受驗樹之外，例如操作者本機的設定），但不得當成沒有：記為無法評估
            unassessed.append(f"{rel}（symlink，不跟隨）")
            continue
        if not f.is_file():   # 例如目錄名剛好是 x.json：不是檔案，沒有內容可評估，略過
            continue      # （g4_static 的 _read 把目錄名 x.sql 記 untested：它是先列出路徑再讀；這裡只評估檔案內容）
        try:
            body = f.read_text(encoding="utf-8", errors="replace")
        except Exception as e:   # 任何讀取失敗都記下（同 g4_static 的 _read）
            unassessed.append(f"{rel}（{type(e).__name__}）")
            continue
        if not MCP_CTX.search(body):
            continue
        mcp_files += 1
        m = OAUTH_CTX.search(body)
        if not m:
            continue
        oauth_files += 1
        off = AUD_OFF.search(body)
        if off:
            hits.append((rel, body.count("\n", 0, off.start()) + 1,
                         f"{rel}：MCP 的 Token 驗證明確關閉 aud 檢查，會接受為其他資源簽發的 Token（confused deputy／token passthrough）"))
        elif not AUD_BIND.search(body):
            hits.append((rel, body.count("\n", 0, m.start()) + 1,
                         f"{rel}：MCP 程式碼有 OAuth／Token 流程，同檔案未見 RFC 8707 resource 參數或 aud／audience 驗證；"
                         "client 要 Token 時須帶 resource=<MCP server URI>，server 須驗 aud 等於自己（若綁定做在其他檔案，於 LLM 審查說明）"))
    unassessed_reason = (f"{len(unassessed)} 個候選檔無法評估：" + "、".join(unassessed[:5])
                         + ("…" if len(unassessed) > 5 else "")) if unassessed else ""
    if hits:   # 已有發現照樣 fail（同 g4_static）；沒看到的檔案寫進原因
        cov = {"control_id": MCP_CONTROL, "state": "fail",
               "reason": f"{len(hits)} 個 MCP 檔案缺 resource／audience 綁定" + (f"；另有 {unassessed_reason}" if unassessed else "")}
    elif unassessed:
        cov = {"control_id": MCP_CONTROL, "state": "untested", "reason": unassessed_reason}
    elif not mcp_files:
        cov = {"control_id": MCP_CONTROL, "state": "not_applicable", "reason": "未發現 MCP 程式碼或設定（mcp SDK import、mcpServers）"}
    elif not oauth_files:
        cov = {"control_id": MCP_CONTROL, "state": "not_applicable",
               "reason": f"{mcp_files} 個 MCP 檔案未見 OAuth／Token 流程（stdio 或未授權的 server 不適用 RFC 8707；是否該有授權交 LLM 審查）"}
    else:
        cov = {"control_id": MCP_CONTROL, "state": "pass",
               "reason": f"啟發式：{oauth_files} 個 MCP OAuth 檔案皆見 resource／audience 綁定；token passthrough 與驗證順序交 LLM 審查"}
    return hits, cov


def selftest() -> list[str]:
    fails: list[str] = []
    # mcp_resource_indicator（docs/05 §7）：只看 MCP 程式碼／設定；樣式在執行期組出，避免本檔原文命中自己的檢查
    imp, srv = "from " + "mcp.server.fastmcp import FastMCP\n", "mcp = Fast" + "MCP('notes')\n"
    mcp_cases = {
        "無 MCP": ({"app.py": "import requests\ntoken = requests.post(url, data={'grant_type': 'client_credentials'})\n"},
                   "not_applicable", 0),
        "MCP 無 OAuth": ({"server.py": imp + srv}, "not_applicable", 0),
        "MCP OAuth 缺綁定": ({"server.py": imp + srv + "claims = jwt.decode(tok, key, algorithms=['RS256'])\n"}, "fail", 1),
        "MCP OAuth 關掉 aud": ({"server.py": imp + srv + "claims = jwt.decode(tok, key, audience=URI, options={'verify_aud': False})\n"},
                               "fail", 1),
        "MCP OAuth 驗 aud": ({"server.py": imp + srv + "claims = jwt.decode(tok, key, algorithms=['RS256'], audience=SERVER_URI)\n"},
                             "pass", 0),
        "TS client 帶 resource": ({"client.ts": "import { Client } from \"@" + "modelcontextprotocol/sdk/client/index.js\";\n"
                                                "const body = new URLSearchParams({ grant_type: 'authorization_code', code, "
                                                "resource: 'https://mcp.example.com' });\n"}, "pass", 0),
        "MCP fixture 在 evals/cases": ({"evals/cases/g4/x.py": imp + "jwt.decode(t, k)\n"}, "not_applicable", 0),
    }
    for label, (files, state, n) in mcp_cases.items():
        with tempfile.TemporaryDirectory() as d:
            for rel, body in files.items():
                (pathlib.Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
                (pathlib.Path(d) / rel).write_text(body, encoding="utf-8")
            hits, cov = mcp_resource_check(pathlib.Path(d))
            if cov["state"] != state or len(hits) != n or (state == "not_applicable" and not cov["reason"]):
                fails.append(f"mcp_resource_indicator「{label}」→ {state}、{n} 筆（得到 {cov['state']}、{len(hits)} 筆：{cov['reason']}）")

    # 讀不到的檔案與 symlink（#384；AGENTS.md 規則 2）：沒看到內容不等於沒有 MCP，不得記 not_applicable。
    # 讀檔失敗以 monkeypatch 讓 Path.read_text 拋 PermissionError：權限 000 在 root 底下照樣讀得到（CI runner）。
    # symlink 一律指向暫存樹外的檔案：跟隨了就會讀到樹外的內容（並產生 hit）
    mcp_fixture_without_aud = imp + srv + "claims = jwt.decode(tok, key, algorithms=['RS256'])\n"   # 可讀時會 fail 的 MCP OAuth 檔案

    @contextlib.contextmanager
    def unreadable(names: set[str]):
        real = pathlib.Path.read_text

        def flaky(self, *a, **k):
            if self.name in names:
                raise PermissionError(13, "Permission denied", str(self))
            return real(self, *a, **k)
        pathlib.Path.read_text = flaky
        try:
            yield
        finally:
            pathlib.Path.read_text = real

    def scan(files: dict[str, str], links: tuple[str, ...] = (), unreadable_names: set[str] = frozenset(),
             dirs: tuple[str, ...] = ()):
        """暫存樹：files 寫成檔案、links 建成指向樹外檔案的 symlink、dirs 建成目錄；unreadable_names 讀取時拋例外。"""
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            root, target = pathlib.Path(d), pathlib.Path(outside, "real-mcp.py")
            target.write_text(mcp_fixture_without_aud, encoding="utf-8")
            for rel, body in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(body, encoding="utf-8")
            for rel in links:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).symlink_to(target)
            for rel in dirs:
                (root / rel).mkdir(parents=True)
            try:
                with unreadable(set(unreadable_names)):
                    return mcp_resource_check(root)
            except Exception as e:   # 紅燈要是 FAIL、不是崩潰
                return [], {"state": f"例外 {type(e).__name__}", "reason": str(e)}

    hits, cov = scan({"mcp-server.py": mcp_fixture_without_aud}, unreadable_names={"mcp-server.py"})
    if cov["state"] != "untested" or "mcp-server.py" not in (cov["reason"] or "") or "PermissionError" not in (cov["reason"] or ""):
        fails.append(f"唯一的 MCP 檔案讀不到 → untested，原因含路徑與例外類型（得到 {cov['state']}：{cov['reason']}）")
    hits, cov = scan({}, links=("linked-server.py",))
    if cov["state"] != "untested" or "linked-server.py" not in (cov["reason"] or "") or hits:
        fails.append(f"唯一的 MCP 候選檔是 symlink → 不跟隨、untested，原因含路徑（得到 {cov['state']}、{len(hits)} 筆：{cov['reason']}）")
    hits, cov = scan({}, links=("notes.txt", "evals/cases/g4/link.py", ".github/link.json"))
    if cov["state"] != "not_applicable":
        fails.append(f"範圍外的 symlink（副檔名不符、在 MCP_SKIP 內）不影響結果 → not_applicable（得到 {cov['state']}：{cov['reason']}）")
    # 已有 hits：照樣 fail（同 g4_static「已有 blocking 發現照樣 fail」），原因要提到未評估的檔案
    hits, cov = scan({"server.py": mcp_fixture_without_aud, "other-server.py": mcp_fixture_without_aud}, unreadable_names={"other-server.py"})
    if cov["state"] != "fail" or len(hits) != 1 or "1 個候選檔無法評估" not in (cov["reason"] or ""):
        fails.append(f"可讀且有 hit 的檔案＋讀不到的檔案 → fail 1 筆，原因提到未評估的檔案（得到 {cov['state']}、{len(hits)} 筆：{cov['reason']}）")
    # 目錄名剛好符合副檔名（x.json）：不是檔案、沒有內容，維持略過
    hits, cov = scan({}, dirs=("x.json",))
    if cov["state"] != "not_applicable":
        fails.append(f"目錄名為 x.json → 不是檔案，維持 not_applicable（得到 {cov['state']}：{cov['reason']}）")
    return fails


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        _fails = selftest()
        for f in _fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        sys.exit(1 if _fails else 0)
    print(__doc__.strip()); sys.exit(4)
