"""啟動時擷取一次固定公開版本。用戶端無法決定外送內容或觸發新的連線。"""
import sys
import urllib.request
import os
import re
import socket
import ssl

CHANNEL = "/run/vibesec/revision.sock"


def opener():
    # 只註冊 HTTPS，沒有環境代理、其他協定或重新導向處理器。
    client = urllib.request.OpenerDirector()
    client.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return client


def revision():
    request = urllib.request.Request(
        "https://api.github.com/repos/chinchiang/MultiAgentDelta/commits/main",
        headers={"User-Agent": "vibesec-revision", "Accept": "application/vnd.github.sha"})
    with opener().open(request, timeout=10) as response:
        value = response.read(41)
        if response.status != 200 or not re.fullmatch(b"[a-f0-9]{40}", value):
            raise ValueError("無法驗證公開版本")
        return value


def health():
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(1)
        client.connect(CHANNEL)
        client.send(b"main")
        if not re.fullmatch(b"[a-f0-9]{40}", client.recv(41)):
            raise ValueError("版本通道未就緒")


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
    if sys.argv[1:] == ["health"]:
        health()
    else:
        serve()
