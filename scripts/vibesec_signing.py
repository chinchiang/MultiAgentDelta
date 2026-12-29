#!/usr/bin/env python3
"""VibeSec 審查呼叫紀錄簽章模組（#321、ADR 0007）：以 OpenSSH `ssh-keygen -Y sign` / `-Y verify` 簽章與驗證呼叫紀錄。

設計重點：
  - 不新增 Python 相依（CI 無 cryptography），直接呼叫系統的 ssh-keygen。
  - namespace 固定為 vibesec-review-call；不同 namespace 的簽章驗證必敗。
  - 簽章私鑰（預設 ~/.config/vibesec/review-signing-key，或環境變數 VIBESEC_REVIEW_SIGNING_KEY）與
    審查包指紋金鑰（~/.config/vibesec/fingerprint-key）分開；工具不自動建立私鑰，由維護者手動產生（0600）。
  - 公鑰清單位於受信任樹 config/review-signers（OpenSSH allowed_signers 格式），CI 無需任何 secret 即可驗證。
  - ssh-keygen 缺席時拋出 SshKeygenMissing（呼叫端須記工具缺席 / incomplete，AGENTS.md 規則 2）。
"""
from __future__ import annotations
import hashlib, json, os, pathlib, shutil, stat, subprocess, sys, tempfile

NAMESPACE = "vibesec-review-call"
SIGNING_KEY_ENV = "VIBESEC_REVIEW_SIGNING_KEY"
SIGNING_KEY_REL = pathlib.Path(".config/vibesec/review-signing-key")
ALLOWED_SIGNERS_REL = pathlib.Path("config/review-signers")


class SshKeygenMissing(RuntimeError):
    """PATH 上找不到 ssh-keygen，無法簽章或驗證呼叫紀錄（工具缺席 → incomplete）。"""


class SigningKeyUnavailable(RuntimeError):
    """簽章私鑰不存在、無法讀取或權限過寬（非 0600）。"""


def canonical_bytes(payload: dict) -> bytes:
    """呼叫紀錄 payload 的穩定序列化位元組（sort_keys + 緊湊分隔），供簽章、驗證與計算 SHA-256。"""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def payload_sha256(payload: dict) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _ssh_keygen(binary: str | None = None) -> str:
    found = shutil.which(binary) if binary else shutil.which("ssh-keygen")
    if not found:
        raise SshKeygenMissing("PATH 上找不到 ssh-keygen，無法簽章或驗證呼叫紀錄")
    return found


def find_signing_key(environ=None, home: pathlib.Path | None = None) -> pathlib.Path:
    """取得簽章私鑰路徑（不自動建立）。缺席、非一般檔案或權限比 0600 寬 → SigningKeyUnavailable。"""
    env = os.environ if environ is None else environ
    override = env.get(SIGNING_KEY_ENV)
    if override:
        p = pathlib.Path(override).expanduser()
    else:
        base = home if home is not None else pathlib.Path(env.get("HOME") or str(pathlib.Path.home()))
        p = base / SIGNING_KEY_REL
    try:
        st = p.stat()
    except OSError:
        raise SigningKeyUnavailable(f"找不到簽章私鑰 {p}（請以 ssh-keygen -t ed25519 建立並設 chmod 600）") from None
    if not stat.S_ISREG(st.st_mode):
        raise SigningKeyUnavailable(f"簽章私鑰路徑不是一般檔案：{p}")
    if os.name == "posix" and (st.st_mode & 0o077):
        raise SigningKeyUnavailable(f"簽章私鑰權限過寬（{oct(st.st_mode & 0o777)}，須為 0600）：{p}")
    return p


def has_allowed_signers(allowed_signers: pathlib.Path) -> bool:
    """allowed_signers 是否存在且至少有一筆非註解、非空白的公鑰條目。"""
    try:
        text = allowed_signers.read_text(encoding="utf-8")
    except OSError:
        return False
    return any(ln.strip() and not ln.lstrip().startswith("#") for ln in text.splitlines())


def sign(data: bytes, key_path: pathlib.Path, *, namespace: str = NAMESPACE, ssh_keygen: str | None = None) -> str:
    """以 OpenSSH ssh-keygen -Y sign 簽署 data，回傳 armored SSHSIG 字串。"""
    exe = _ssh_keygen(ssh_keygen)
    key_path = pathlib.Path(key_path)
    if not key_path.is_file():
        raise SigningKeyUnavailable(f"找不到簽章私鑰：{key_path}")
    with tempfile.TemporaryDirectory(prefix="vibesec-sign-") as d:
        msg = pathlib.Path(d) / "payload.bin"
        msg.write_bytes(data)
        r = subprocess.run([exe, "-Y", "sign", "-f", str(key_path), "-n", namespace, str(msg)],
                           capture_output=True, text=True, encoding="utf-8", timeout=30)
        sig_path = pathlib.Path(str(msg) + ".sig")
        if r.returncode != 0 or not sig_path.is_file():
            raise SigningKeyUnavailable(f"ssh-keygen 簽章失敗（exit {r.returncode}）：{(r.stderr or '').strip()[-200:]}")
        return sig_path.read_text(encoding="utf-8")


def verify(data: bytes, signature: str, allowed_signers: pathlib.Path, *,
           namespace: str = NAMESPACE, ssh_keygen: str | None = None) -> tuple[bool, str]:
    """以 allowed_signers 驗證 data 的 OpenSSH 簽章 → (是否有效, 簽章者 principal 或失敗原因)。
    ssh-keygen 缺席時拋出 SshKeygenMissing（由呼叫端記為工具缺席 / incomplete）。"""
    exe = _ssh_keygen(ssh_keygen)
    allowed_signers = pathlib.Path(allowed_signers)
    if not has_allowed_signers(allowed_signers):
        return False, "沒有受信任的簽章公鑰"
    if not isinstance(signature, str) or "BEGIN SSH SIGNATURE" not in signature:
        return False, "簽章格式不符（非 OpenSSH SSHSIG）"
    with tempfile.TemporaryDirectory(prefix="vibesec-verify-") as d:
        sig_path = pathlib.Path(d) / "payload.sig"
        sig_path.write_text(signature, encoding="utf-8")
        fp = subprocess.run([exe, "-Y", "find-principals", "-s", str(sig_path), "-f", str(allowed_signers)],
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
        principals = [ln.strip() for ln in (fp.stdout or "").splitlines() if ln.strip()]
        if fp.returncode != 0 or not principals:
            return False, "簽章公鑰不在受信任的 allowed_signers 清單中"
        for principal in principals:
            vr = subprocess.run([exe, "-Y", "verify", "-f", str(allowed_signers), "-I", principal,
                                 "-n", namespace, "-s", str(sig_path)],
                                input=data, capture_output=True, timeout=30)
            if vr.returncode == 0:
                return True, principal
        return False, "簽章驗證失敗（內容已遭改動或 namespace 不符）"


def selftest() -> list[str]:
    fails: list[str] = []
    try:
        exe = _ssh_keygen()
    except SshKeygenMissing as e:
        return [f"本機缺少 ssh-keygen：{e}"]
    with tempfile.TemporaryDirectory(prefix="vibesec-sign-self-") as d:
        D = pathlib.Path(d)
        k1, k2 = D / "k1", D / "k2"
        for k in (k1, k2):
            subprocess.run([exe, "-t", "ed25519", "-N", "", "-f", str(k), "-q"], check=True, timeout=30)
            k.chmod(0o600)
        allowed = D / "allowed_signers"
        pub1 = pathlib.Path(str(k1) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
        allowed.write_text(f'tester namespaces="{NAMESPACE}" {" ".join(pub1)}\n', encoding="utf-8")
        data = canonical_bytes({"provider": "openai-cloud", "round": 1})
        sig = sign(data, k1)
        ok, who = verify(data, sig, allowed)
        if not ok or who != "tester":
            fails.append(f"有效簽章應通過（得到 ok={ok}, who={who!r}）")
        ok2, _ = verify(data + b" ", sig, allowed)
        if ok2:
            fails.append("內容改一個位元組必須驗證失敗")
        sig2 = sign(data, k2)
        ok3, _ = verify(data, sig2, allowed)
        if ok3:
            fails.append("不在 allowed_signers 的金鑰必須驗證失敗")
        sig_ns = sign(data, k1, namespace="other-namespace")
        ok4, _ = verify(data, sig_ns, allowed)
        if ok4:
            fails.append("namespace 不同的簽章必須驗證失敗")
        empty_allowed = D / "empty_signers"
        empty_allowed.write_text("# comment only\n", encoding="utf-8")
        ok5, why5 = verify(data, sig, empty_allowed)
        if ok5 or "沒有受信任的簽章公鑰" not in why5:
            fails.append(f"空的 allowed_signers 應失敗並寫明原因（得到 ok={ok5}, why={why5!r}）")
        try:
            verify(data, sig, allowed, ssh_keygen="nonexistent-ssh-keygen-vibesec")
            fails.append("ssh-keygen 缺席須拋出 SshKeygenMissing")
        except SshKeygenMissing:
            pass
    return fails


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        fs = selftest()
        for f in fs:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fs else f"失敗 {len(fs)} 項"))
        sys.exit(1 if fs else 0)
    print(__doc__)
    sys.exit(0)
