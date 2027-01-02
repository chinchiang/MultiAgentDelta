"""啟動時擷取一次固定公開版本。用戶端無法決定外送內容或觸發新的連線。"""
import http.client
import os
import re
import socket
import ssl

CHANNEL = "/run/vibesec/revision.sock"


def revision():
    conn = http.client.HTTPSConnection("api.github.com", timeout=10, context=ssl.create_default_context())
    try:
        conn.request("GET", "/repos/chinchiang/MultiAgentDelta/commits/main",
                     headers={"User-Agent": "vibesec-revision", "Accept": "application/vnd.github.sha"})
        response = conn.getresponse()
        value = response.read(41)
        if response.status != 200 or not re.fullmatch(b"[a-f0-9]{40}", value):
            raise ValueError("無法驗證公開版本")
        return value
    finally:
        conn.close()


def reply(channel, value):
    channel.settimeout(1)
    channel.send(value if channel.recv(5) == b"main" else b"denied")


def serve():
    value = revision()
    os.umask(0o077)
    if os.path.lexists(CHANNEL):
        os.unlink(CHANNEL)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(CHANNEL)
        server.listen(8)
        while True:
            channel, _ = server.accept()
            with channel:
                try:
                    reply(channel, value)
                except OSError:
                    continue


if __name__ == "__main__":
    serve()
