"""G1 靜態核對鎖定的 PyPI 發行檔，不解壓到檔案系統、不執行套件程式。"""
import hashlib
import io
import re
import stat
import tarfile
import urllib.parse
import zipfile
from pathlib import PurePosixPath

import https_only

LIMIT = 128 * 1024 * 1024
BUILD_FILES = {"setup.py", "setup.cfg", "pyproject.toml"}


def pins(path, name, version):
    if not version or path.is_symlink():
        raise ValueError("無固定版本或鎖定檔為符號連結")
    def same(n):
        return re.sub(r"[-_.]+", "-", n.lower()) == name
    if path.name == "uv.lock":
        import tomllib
        packages = tomllib.loads(path.read_text(encoding="utf8"))["package"]
        rows = [p for p in packages if same(p["name"]) and p["version"] == version
                and p["source"].get("registry") == "https://pypi.org/simple"]
        if len(rows) != 1:
            raise ValueError("uv.lock 來源不唯一")
        row = rows[0]
        files = row.get("wheels", []) + ([row["sdist"]] if row.get("sdist") else [])
        return {f["hash"].removeprefix("sha256:") for f in files if f["hash"].startswith("sha256:")}
    if not re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
        raise ValueError("不支援的 Python 鎖定檔")
    lines = path.read_text(encoding="utf8").replace("\\\n", " ").splitlines()
    rows = [m[2] for line in lines if (m := re.fullmatch(
        r"([\w.-]+)==" + re.escape(version) + r"((?:\s+--hash=sha256:[a-f0-9]{64})+)\s*", line.strip()))
            and same(m[1])]
    if len(rows) != 1:
        raise ValueError("缺少唯一的雜湊鎖定列")
    return set(re.findall(r"sha256:([a-f0-9]{64})", rows[0]))


def download(row):
    url = row["url"]
    if urllib.parse.urlsplit(url)[:2] != ("https", "files.pythonhosted.org"):
        raise ValueError("非 PyPI 檔案來源")
    if not 0 < row["size"] <= LIMIT:
        raise ValueError("發行檔大小超出限制")
    with https_only._https_only_opener().open(url, timeout=45) as response:
        return response.read(row["size"] + 1)


def inspect_archive(blob, wheel):
    """拒絕重複路徑、特殊檔與過大的成員。只讀取安裝或啟動相關程式。"""
    files, seen = {}, set()
    total = 0
    with (zipfile.ZipFile(io.BytesIO(blob)) if wheel else
          tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")) as archive:
        for item in (archive.infolist() if wheel else archive):
            name = item.filename if wheel else item.name
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name or path in seen:
                raise ValueError("不安全或重複的封存路徑")
            seen.add(path)
            size = item.file_size if wheel else item.size
            total += size
            if len(seen) > 50000 or total > 1024**3 or size < 0:
                raise ValueError("封存檔超出限制")
            directory = item.is_dir() if wheel else item.isdir()
            if directory:
                continue
            # 原始碼內與建置描述無關的連結不讀取，也不跟隨連結。
            if not wheel and (len(path.parts) != 2 or path.name not in BUILD_FILES):
                continue
            if (stat.S_ISLNK(item.external_attr >> 16) if wheel else not item.isfile()):
                raise ValueError("不支援的封存成員")
            if wheel:
                parts = path.parts
                if len(parts) >= 3 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib"):
                    parts = parts[2:]
                if not (len(parts) == 1 and path.suffix == ".pth" or
                        parts[0].split(".")[0] in ("sitecustomize", "usercustomize")):
                    continue
            if size > 512*1024 or len(files) >= 32:
                raise ValueError("安裝腳本超出限制")
            with (archive.open(item) if wheel else archive.extractfile(item)) as stream:
                files[name] = stream.read().decode("utf8")
    if not wheel and not files:
        raise ValueError("原始碼缺少建置描述")
    if wheel and not any(str(p).endswith(".dist-info/WHEEL") for p in seen):
        raise ValueError("缺少 wheel 描述")
    return files


def audit(name, version, hashes, fetch=download, metadata=None):
    from packaging.tags import sys_tags
    from packaging.utils import parse_wheel_filename, canonicalize_name
    from packaging.version import Version
    if not hashes or not re.fullmatch(r"[a-z0-9-]+", name) or not re.fullmatch(r"[A-Za-z0-9.+!-]+", version):
        raise ValueError("缺少可信鎖定資訊")
    if metadata is None:
        metadata = https_only.get_json(f"https://pypi.org/pypi/{name}/{version}/json",
                                       timeout=12, retries=2, backoff=1,
                                       transport=https_only.UrllibHttpsOnly(user_agent="vibesec-g1"))
    if canonicalize_name(metadata["info"]["name"]) != name or Version(metadata["info"]["version"]) != Version(version):
        raise ValueError("PyPI 回應不符")
    if not hashes.issubset({r["digests"]["sha256"] for r in metadata["urls"]}):
        raise ValueError("鎖定的雜湊未見於官方索引")
    tags = set(sys_tags())
    evidence, hooks = [], {}
    wheel_count = 0
    for row in metadata["urls"]:
        digest = row["digests"]["sha256"]
        if digest not in hashes:
            continue
        filename = row["filename"]
        wheel = filename.endswith(".whl")
        if wheel:
            pkg, ver, _, supported = parse_wheel_filename(filename)
            if pkg != name or ver != Version(version):
                raise ValueError("wheel 套件或版本不符")
            if tags.isdisjoint(supported):
                continue
            wheel_count += 1
        elif not filename.endswith(".tar.gz"):
            raise ValueError("不支援的原始碼格式")
        if row.get("yanked") or len(evidence) >= 8:
            raise ValueError("發行檔撤回或數量超出限制")
        blob = fetch(row)
        if len(blob) != row["size"] or hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError("發行檔 SHA-256 或長度不符")
        files = inspect_archive(blob, wheel)
        hooks.update({filename + "/" + k: v for k, v in files.items()})
        evidence.append({"filename": filename, "sha256": digest, "files": sorted(files)})
    if not wheel_count:
        raise ValueError("無相容的已鎖定 wheel，無法排除原始碼建置")
    return evidence, hooks
