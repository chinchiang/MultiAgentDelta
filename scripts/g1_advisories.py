"""將 Trivy 與待複查套件的 PyPI 公告轉成 Grype 比對資料。只向 PyPI 查詢受信任清單。"""
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re

import https_only


def lookup(name, version):
    if not re.fullmatch(r"[a-z0-9.-]+", name) or not re.fullmatch(r"[0-9.]+", version):
        raise ValueError("複查套件名稱或版本錯誤")
    return https_only.get_json(f"https://pypi.org/pypi/{name}/{version}/json", timeout=10,
                               retries=2, backoff=1, transport=https_only.UrllibHttpsOnly(user_agent="vibesec-g1"))


def match(source, name, version, kind, locations, vid, aliases, fixes, severity=None):
    return {"source": source, "artifact": {"name": name, "version": version, "type": kind,
            "locations": [{"path": p} for p in locations]},
            "vulnerability": {"id": vid, "severity": severity, "fix": {"versions": fixes}},
            "relatedVulnerabilities": [{"id": a} for a in aliases]}


def trivy_matches(report):
    if report.get("SchemaVersion") != 2 or not isinstance(report.get("Results"), list) or not report["Results"]:
        raise ValueError("Trivy 缺少有效掃描結果")
    scanned = False
    for row in report["Results"]:
        if row.get("Class") in ("lang-pkgs", "os-pkgs"):
            scanned = True
        kind = {"npm": "npm", "yarn": "npm", "pnpm": "npm", "uv": "python",
                "pip": "python", "poetry": "python"}.get(row.get("Type"), row.get("Type"))
        vulns = row.get("Vulnerabilities", [])
        if not isinstance(vulns, list):
            raise ValueError("Trivy 漏洞清單格式錯誤")
        for v in vulns:
            fixes = [x.strip() for x in v.get("FixedVersion", "").split(",") if x.strip()]
            yield match("Trivy", v["PkgName"], v["InstalledVersion"], kind, [row["Target"]],
                        v["VulnerabilityID"], [], fixes, v.get("Severity"))
    if not scanned:
        raise ValueError("Trivy 未掃描相依套件")


def tracked_matches(sbom, review, fetch=lookup):
    components = sbom["components"]
    if not isinstance(components, list) or not components:
        raise ValueError("SBOM 缺少元件")
    for name, (version, reason) in review["packages"].items():
        found = [c for c in components if c.get("purl", "").split("?")[0] == f"pkg:pypi/{name}@{version}"]
        if not found:
            continue
        paths = sorted({p["value"] for c in found for p in c.get("properties", [])
                        if p["name"].startswith("syft:location:") and p["name"].endswith(":path")})
        try:
            data = fetch(name, version)
        except Exception as exc:
            raise ValueError(f"PyPI 複查失敗：{name}（{type(exc).__name__}）") from exc
        if data["info"]["version"] != version or data["info"]["name"].lower() != name or not isinstance(data["vulnerabilities"], list):
            raise ValueError("PyPI 回應與複查目標不符")
        for entry in data["vulnerabilities"]:
            if entry.get("withdrawn"):
                continue
            if not isinstance(entry["aliases"], list) or not isinstance(entry["fixed_in"], list):
                raise ValueError("PyPI 公告格式錯誤")
            m = match("PyPI", name, version, "python", paths, entry["id"], entry["aliases"], entry["fixed_in"])
            m["review"] = {k: review[k] for k in ("owner", "checked_at", "review_by")}
            m["review"].update(reason=reason, overdue=datetime.now(timezone.utc).date() > date.fromisoformat(review["review_by"]))
            yield m


def combine(matches):
    # 只合併同生態系、同套件版本且有共同公告識別碼的紀錄。跨來源保留路徑與別名。
    groups = {}
    for m in matches:
        art, vuln = m["artifact"], m["vulnerability"]
        key = (art.get("type"), art["name"], art["version"])
        fixes = (vuln.get("fix") or {}).get("versions", [])
        if not isinstance(fixes, list) or not all(isinstance(v, str) for v in fixes):
            raise ValueError("修補版本格式錯誤")
        ids = {vuln["id"], *(v["id"] for v in m.get("relatedVulnerabilities") or [])}
        if not all(isinstance(x, str) and x.strip() for x in (*key[1:], *ids)):
            raise ValueError("缺少套件或公告識別碼")
        bucket = groups.setdefault(key, [])
        merged = [m]
        for other_ids, rows in bucket[:]:
            if ids & other_ids:
                bucket.remove((other_ids, rows))
                ids.update(other_ids)
                merged = rows + merged
        bucket.append((ids, merged))

    for bucket in groups.values():
        for ids, rows in bucket:
            first = rows[0]
            primary = first["vulnerability"]
            paths = sorted({p["path"] for r in rows for p in r["artifact"].get("locations") or []})
            fixes = sorted({v for r in rows for v in (r["vulnerability"].get("fix") or {}).get("versions") or []})
            yield {**first, "sources": sorted({r.get("source", "Grype") for r in rows}),
                   "review": next((r["review"] for r in rows if r.get("review")), None),
                   "artifact": {**first["artifact"], "locations": [{"path": p} for p in paths]},
                   "relatedVulnerabilities": [{"id": v} for v in sorted(ids - {primary["id"]})],
                   "vulnerability": {**primary, "fix": {"versions": fixes}}}


def attach_assessments(matches, review, root):
    """只對版本、公告與受測設定均相符的套件標註靜態判讀。永不從比對清單移除項目。"""
    inputs = review.get("inputs", {})
    if not inputs:
        return
    try:
        for name, digest in inputs.items():
            path = root / name
            if (not path.is_file() or not path.resolve().is_relative_to(root.resolve())
                    or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
                return
    except OSError:
        return
    for match_row in matches:
        record = match_row.get("review")
        if not record or record["overdue"]:
            continue
        art = match_row["artifact"]
        ids = {match_row["vulnerability"]["id"], *(a["id"] for a in match_row["relatedVulnerabilities"])}
        rows = [r for i, r in review.get("assessments", {}).items()
                if i in ids and (r["package"], r["version"]) == (art["name"], art["version"])]
        if len(rows) == 1:
            record.update(scope=review["scope"], assessment=rows[0])


def supplement(grype, trivy, sbom):
    review = json.loads((Path(__file__).resolve().parents[1] / "config/dependency-review.json").read_text())
    more = [*trivy_matches(json.loads(Path(trivy).read_text())),
            *tracked_matches(json.loads(Path(sbom).read_text()), review)]
    matches = list(combine(grype["matches"] + more))
    attach_assessments(matches, review, Path.cwd())
    return {"matches": matches}
