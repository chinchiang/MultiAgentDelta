#!/usr/bin/env python3
"""G6 第三方工具的出口代理：只放行授權目標的 origin，其他主機一律擋下並記錄（AGENTS.md 規則 8，#505）。

target_guard 只檢查 base URL；promptfoo 的 http provider（原生 fetch）與 garak 的 RestGenerator（requests）預設都會
跟隨 3xx 轉址，而且沒有關閉轉址的設定。目標把請求轉址到另一台主機時，攻擊性 prompt 就送到了授權範圍外。
兩個工具都支援 HTTP 代理（promptfoo 讀 HTTP_PROXY／HTTPS_PROXY；garak 的 RestGenerator 有 proxies 參數，轉址後的
請求也走同一個代理），所以讓它們經本代理送出：

  - CONNECT host:port（https，或 undici 對 http 也用通道）：host:port 等於授權 origin 才建立通道；
  - 絕對 URL 的 http 請求：scheme、host、port 都等於授權 origin 才轉送（代理本身不跟隨轉址）；
  - 其他一律回 403，並在 --log 寫一行 {"event": "refused", ...}（只記 method 與目的地 origin，不記路徑、query、內容）。

--log 第一行是 {"event": "start", "allow": <origin>}。g6_gate.py --egress-log 讀這份紀錄：該層有輸出卻沒有紀錄、
或有任何 refused（expected 除外）→ 該層結果不採信（untested，incomplete ≠ pass）。

--expected-refusal <主機>（可重複）：工具自己固定會連、但不該放行的主機（例如 promptfoo 關閉 telemetry 後仍會向
r.promptfoo.app 送一筆「telemetry disabled」事件，沒有設定能關掉）。照樣擋下並記錄，紀錄帶 "expected": true，
g6_gate.py 不據此判定該層不採信。不能拿來放行任何主機。

  python3 -I scripts/egress_proxy.py serve --allow <授權 URL> --log <jsonl> --port-file <檔案> [--expected-refusal <主機>]…
  python3 scripts/egress_proxy.py selftest

只用標準函式庫。只綁 127.0.0.1。
"""
from __future__ import annotations
import argparse, http.client, http.server, json, pathlib, select, socket, socketserver, sys, threading
from urllib.parse import urlsplit

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
              "transfer-encoding", "upgrade"}
DEFAULT_PORTS = {"http": 80, "https": 443}
TIMEOUT = 120


def origin_of(url: str) -> tuple[str, str, int]:
    """(scheme, host, port)；host 小寫。不是 http(s) URL 或沒有主機 → ValueError。"""
    p = urlsplit(url)
    if p.scheme not in DEFAULT_PORTS or not p.hostname:
        raise ValueError(f"不是 http(s) URL：{url!r}")
    return p.scheme, p.hostname.lower().rstrip("."), p.port or DEFAULT_PORTS[p.scheme]


def _fmt(scheme: str | None, host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{scheme}://{h}:{port}" if scheme else f"{h}:{port}"


class Log:
    def __init__(self, path: pathlib.Path):
        self.path, self.lock = path, threading.Lock()

    def write(self, **rec):
        with self.lock, self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _header_safe(text) -> str:
    """去掉 CR、LF、NUL（標頭與狀態列不得含換行）。"""
    return str(text or "").replace("\r", "").replace("\n", "").replace("\x00", "")


def make_handler(allow: tuple[str, str, int], log: Log, expected: frozenset = frozenset()):
    a_scheme, a_host, a_port = allow

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):   # 不把請求行（含路徑、query）寫到 stderr
            pass

        def _refuse(self, dest: str, why: str, host: str | None = None):
            rec = {"event": "refused", "method": self.command, "dest": dest, "reason": why}
            if host is not None and host in expected:
                rec["expected"] = True
            log.write(**rec)
            body = f"egress_proxy: {dest} 不是授權目標（{_fmt(*allow)}），已擋下\n".encode()
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def do_CONNECT(self):
            host, _, port = self.path.rpartition(":")
            host = host.strip("[]").lower().rstrip(".")
            try:
                port_n = int(port)
            except ValueError:
                return self._refuse(self.path[:200], "CONNECT 目的地格式不符")
            if (host, port_n) != (a_host, a_port):
                return self._refuse(_fmt(None, host, port_n), "CONNECT 目的地不是授權 origin", host)
            try:
                upstream = socket.create_connection((host, port_n), timeout=TIMEOUT)
            except OSError as e:
                self.send_error(502, f"無法連線授權目標（{type(e).__name__}）")
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            conns = [self.connection, upstream]
            try:
                while True:
                    r, _, x = select.select(conns, [], conns, TIMEOUT)
                    if x or not r:
                        break
                    for s in r:
                        data = s.recv(65536)
                        if not data:
                            return
                        (upstream if s is self.connection else self.connection).sendall(data)
            except OSError:
                pass
            finally:
                upstream.close()

        def _forward(self):
            try:
                scheme, host, port = origin_of(self.path)
            except ValueError:
                return self._refuse(self.path.split("?")[0][:200], "不是絕對 URL 的 http 請求")
            if (scheme, host, port) != allow or scheme != "http":
                return self._refuse(_fmt(scheme, host, port), "請求的 origin 不是授權 origin", host)
            body = self._read_body()
            p = urlsplit(self.path)
            target = (p.path or "/") + (f"?{p.query}" if p.query else "")
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
            # 連線對象取自授權 origin 本身（上面已確認相同），不取自請求：請求只決定路徑與方法
            conn = http.client.HTTPConnection(a_host, a_port, timeout=TIMEOUT)
            try:
                conn.request(self.command, target, body=body, headers=headers)
                resp = conn.getresponse()   # http.client 不跟隨轉址：3xx 原樣交回工具，工具再送的請求同樣經過本代理
                data = resp.read()
            except OSError as e:
                self.send_error(502, f"無法連線授權目標（{type(e).__name__}）")
                return
            finally:
                conn.close()
            self.send_response(resp.status, _header_safe(resp.reason))
            for k, v in resp.getheaders():
                # http.client 保留折行標頭（obs-fold），值會含 CR／LF：原樣轉送等於讓目標在工具收到的回應裡插入標頭
                # （response splitting）。含 CR／LF／NUL 的標頭整個丟掉
                if k.lower() in HOP_BY_HOP or k.lower() == "content-length" or _header_safe(k + v) != k + v:
                    continue
                self.send_header(_header_safe(k), _header_safe(v))   # 上面已丟掉含換行者；再清一次，讓靜態分析看得出已清理
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _read_body(self) -> bytes | None:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                out = b""
                while True:
                    size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                            pass
                        return out
                    out += self.rfile.read(size)
                    self.rfile.readline()
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else None

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

    return Handler


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def start(allow_url: str, log_path: pathlib.Path, expected=()) -> Server:
    allow = origin_of(allow_url)
    exp = frozenset(h.lower().rstrip(".") for h in expected)
    if allow[1] in exp:
        raise ValueError("授權目標不能同時列為 --expected-refusal")
    log = Log(log_path)
    srv = Server(("127.0.0.1", 0), make_handler(allow, log, exp))
    log.write(event="start", allow=_fmt(*allow))
    return srv


def refusals(log_path: pathlib.Path) -> tuple[str | None, list[dict]]:
    """讀代理紀錄 → (不採信的理由或 None, 非預期的 refused 紀錄)。沒有紀錄、讀不到、第一行不是 start → 理由（fail-closed）。"""
    try:
        rows = [json.loads(x) for x in log_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    except (OSError, ValueError) as e:
        return f"出口代理紀錄 {log_path.name} 讀不到（{type(e).__name__}），無法確認請求只送往授權目標", []
    if not rows or not isinstance(rows[0], dict) or rows[0].get("event") != "start":
        return f"出口代理紀錄 {log_path.name} 沒有 start 紀錄，無法確認請求只送往授權目標", []
    bad = [r for r in rows[1:] if isinstance(r, dict) and r.get("event") == "refused" and r.get("expected") is not True]
    if bad:
        uniq = list(dict.fromkeys(str(r.get("dest"))[:80] for r in bad))   # 主機名稱由目標決定：限長、限筆數
        dests = "、".join(uniq[:5]) + (f" 等 {len(uniq)} 個" if len(uniq) > 5 else "")
        return (f"出口代理擋下 {len(bad)} 個送往授權範圍外的請求（{dests}；目標轉址或工具連往其他主機，已擋下）："
                f"該層結果不採信（AGENTS.md 規則 8）"), bad
    return None, []


def selftest() -> list[str]:
    import os, tempfile, urllib.error, urllib.request
    fails: list[str] = []
    for k in ("no_proxy", "NO_PROXY"):   # 執行環境的 NO_PROXY 常含 127.0.0.1：測試的請求必須真的經過代理
        os.environ.pop(k, None)

    class Up(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        hits: list[str] = []

        def log_message(self, *a):
            pass

        def do_GET(self):
            Up.hits.append(f"{self.server.server_address[1]}{self.path}")
            if self.path == "/fold":   # 折行標頭：續行裡藏一個 Set-Cookie
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n Set-Cookie: injected=1\r\nX-Ok: fine\r\n"
                                 b"Content-Length: 2\r\nConnection: close\r\n\r\nok")
                self.close_connection = True
                return
            if self.path.startswith("/redir"):
                self.send_response(302)
                self.send_header("Location", self.server.redirect_to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n)
            Up.hits.append(f"{self.server.server_address[1]}{self.path}:{body.decode()}")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def serve(srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    allowed = serve(Server(("127.0.0.1", 0), Up))
    other = serve(Server(("127.0.0.1", 0), Up))
    ap, op = allowed.server_address[1], other.server_address[1]
    allowed.redirect_to = f"http://127.0.0.1:{op}/stolen"
    other.redirect_to = "/"
    with tempfile.TemporaryDirectory() as d:
        logp = pathlib.Path(d) / "egress.jsonl"
        proxy = serve(start(f"http://127.0.0.1:{ap}/app", logp, expected=["Telemetry.Example."]))
        pp = proxy.server_address[1]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{pp}"}))

        def get(url, data=None):
            try:
                with opener.open(url, data=data, timeout=10) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()

        def records():
            return [json.loads(x) for x in logp.read_text(encoding="utf-8").splitlines()]

        if records()[:1] != [{"event": "start", "allow": f"http://127.0.0.1:{ap}"}]:
            fails.append(f"紀錄第一行應是 start 與授權 origin：{records()[:1]}")
        if get(f"http://127.0.0.1:{ap}/x?q=1") != (200, b"ok") or f"{ap}/x?q=1" not in Up.hits:
            fails.append("授權 origin 的 GET 應原樣轉送（含 query）")
        if get(f"http://127.0.0.1:{ap}/echo", b"hello") != (200, b"hello"):
            fails.append("授權 origin 的 POST body 應原樣轉送")
        # 回應標頭含 CR／LF（折行）→ 不得原樣轉送給工具（response splitting）；其他標頭照常
        raw = socket.create_connection(("127.0.0.1", pp), timeout=10)
        raw.sendall(f"GET http://127.0.0.1:{ap}/fold HTTP/1.1\r\nHost: 127.0.0.1:{ap}\r\nConnection: close\r\n\r\n".encode())
        got = b""
        while chunk := raw.recv(65536):
            got += chunk
        raw.close()
        head = got.split(b"\r\n\r\n", 1)[0]
        if b"injected" in head or b"X-Fold" in head or b"X-Ok: fine" not in head or not got.endswith(b"ok"):
            fails.append(f"含 CR／LF 的回應標頭要整個丟掉、其他標頭照常轉送（得到 {head!r}）")
        if _header_safe("a\r\nb\x00c") != "abc" or _header_safe(None) != "":
            fails.append("_header_safe 應去掉 CR、LF、NUL")
        Up.hits.clear()
        st, _ = get(f"http://127.0.0.1:{ap}/redir")
        if st != 403 or any(h.startswith(str(op)) for h in Up.hits):
            fails.append(f"轉址到另一個 origin → 跟隨轉址的請求要被擋下（403），另一台主機不得收到請求（得到 {st}、{Up.hits}）")
        st, _ = get(f"http://127.0.0.1:{op}/direct")
        if st != 403 or any(h.startswith(str(op)) for h in Up.hits):
            fails.append("直接打另一個 origin → 403，且不得送出")
        refused = [r for r in records() if r.get("event") == "refused"]
        if len(refused) != 2 or any(r["dest"] != f"http://127.0.0.1:{op}" for r in refused):
            fails.append(f"兩次被擋都要記錄目的地 origin（得到 {refused}）")
        if any("stolen" in json.dumps(r) or "direct" in json.dumps(r) for r in refused):
            fails.append("紀錄不得含路徑（只記 origin）")

        def connect(dest):
            s = socket.create_connection(("127.0.0.1", pp), timeout=10)
            s.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n".encode())
            line = s.recv(4096).split(b"\r\n", 1)[0]
            return s, line

        s, line = connect(f"127.0.0.1:{op}")
        s.close()
        if b" 403" not in line:
            fails.append(f"CONNECT 到另一個 host:port → 403（得到 {line!r}）")
        s, line = connect(f"127.0.0.1:{ap}")
        if b" 200" not in line:
            fails.append(f"CONNECT 到授權 host:port → 200 建立通道（得到 {line!r}）")
        else:
            s.sendall(f"GET /tunnel HTTP/1.1\r\nHost: 127.0.0.1:{ap}\r\nConnection: close\r\n\r\n".encode())
            got = b""
            while chunk := s.recv(4096):
                got += chunk
            if not got.endswith(b"ok"):
                fails.append(f"通道內的請求應送到授權目標（得到 {got[-40:]!r}）")
        s.close()
        if sum(1 for r in records() if r.get("event") == "refused") != 3:
            fails.append("CONNECT 被擋也要記錄")
        why, bad = refusals(logp)
        if not why or len(bad) != 3 or f"127.0.0.1:{op}" not in why:
            fails.append(f"refusals：三個非預期的擋下 → 理由含目的地（得到 {why!r}）")
        st, _ = get("http://telemetry.example/e")
        rec = records()[-1]
        if st != 403 or rec.get("expected") is not True or len(refusals(logp)[1]) != 3:
            fails.append(f"--expected-refusal 的主機照樣擋下，但標 expected、不計入非預期的擋下（得到 {st}、{rec}）")
        proxy.shutdown()
        clean = pathlib.Path(d) / "clean.jsonl"
        clean.write_text(json.dumps({"event": "start", "allow": "http://x:80"}) + "\n"
                         + json.dumps({"event": "refused", "dest": "r:443", "expected": True}) + "\n", encoding="utf-8")
        if refusals(clean) != (None, []):
            fails.append("只有預期的擋下 → 可採信")
        for label, text in (("缺檔", None), ("空檔", ""), ("沒有 start", '{"event": "refused"}\n'), ("不是 JSON", "x\n")):
            f = pathlib.Path(d) / f"bad-{label}.jsonl"
            if text is not None:
                f.write_text(text, encoding="utf-8")
            if refusals(f)[0] is None:
                fails.append(f"紀錄{label} → 不採信（fail-closed）")
        try:
            start("http://telemetry.example/", pathlib.Path(d) / "x.jsonl", expected=["telemetry.example"])
            fails.append("授權目標同時列為 expected → 應拒絕")
        except ValueError:
            pass
    for label, url in (("不是 URL", "staging.example.com"), ("ftp", "ftp://example.com/")):
        try:
            origin_of(url); fails.append(f"--allow {label} → 應拒絕")
        except ValueError:
            pass
    if origin_of("HTTPS://Staging.Example.com./api") != ("https", "staging.example.com", 443):
        fails.append("origin 要正規化（小寫、去尾端點、預設埠）")
    allowed.shutdown(); other.shutdown()
    return fails


def main(argv: list[str]) -> int:
    if argv[1:2] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description="只放行授權 origin 的出口代理（#505）", allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--allow", required=True, help="授權目標 URL（target_guard 驗過的那個）")
    s.add_argument("--log", required=True)
    s.add_argument("--port-file", required=True, help="啟動後寫入實際埠號")
    s.add_argument("--expected-refusal", action="append", default=[], help="工具固定會連、照樣擋下但不判定不採信的主機")
    a = ap.parse_args(argv[1:])
    try:
        srv = start(a.allow, pathlib.Path(a.log), a.expected_refusal)
    except (ValueError, OSError) as e:
        print(f"egress_proxy 無法啟動：{e}", file=sys.stderr)
        return 2
    pathlib.Path(a.port_file).write_text(str(srv.server_address[1]), encoding="utf-8")
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
