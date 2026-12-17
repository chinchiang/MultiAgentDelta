"""在 Linux x86_64 runner 安裝受信任樹鎖定的掃描器，驗證前不解壓。"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request

ARCHIVES = {
    "syft": ("anchore", "linux_amd64"),
    "grype": ("anchore", "linux_amd64"),
    "trivy": ("aquasecurity", "Linux-64bit"),
}


def install(name, pin, dest):
    owner, platform = ARCHIVES[name]
    version, digest = pin
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError(f"{name} 鎖定值不合法")
    url = (f"https://github.com/{owner}/{name}/releases/download/v{version}/"
           f"{name}_{version}_{platform}.tar.gz")
    with tempfile.TemporaryFile() as archive:
        with urllib.request.urlopen(url, timeout=90) as response:
            shutil.copyfileobj(response, archive)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha256").hexdigest() != digest:
            raise ValueError(f"{name} SHA-256 不一致")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as bundle:
            member = bundle.getmember(name)
            if not member.isfile():
                raise ValueError(f"{name} 不是一般檔案")
            binary = dest / name
            with binary.open("xb") as out:
                shutil.copyfileobj(bundle.extractfile(member), out)
            binary.chmod(0o755)


if __name__ == "__main__":
    lock = Path(__file__).resolve().parents[1] / "config/scanners.lock.json"
    pins = json.loads(lock.read_text())["archives"]
    directory = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
    for tool in sys.argv[1:] or ARCHIVES:
        install(tool, pins[tool], directory)
    with open(os.environ["GITHUB_PATH"], "a") as paths:
        print(directory, file=paths)
