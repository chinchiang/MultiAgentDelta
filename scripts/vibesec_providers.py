#!/usr/bin/env python3
"""VibeSec provider 的送出判斷（AGENTS.md 規則 7「不得外傳」）：某份內容能不能送給某個 provider，只有這一份判斷。

  load_config(root)                         讀 config/providers.yaml（整份：providers 與 rotation），合併不入版控的
                                            config/providers.local.yaml（不得改分級與敏感 provider 路由，#537）
  config_problems(config)                    providers.yaml 的問題：啟用中的 provider 用範例占位網域（validate 用）
  override_tracked(root)                     覆寫檔是否被 git 追蹤（validate 用）
  may_send(config, name, data_class)         → (True, None) 或 (False, 原因)
  model_family(config, model)                紀錄的 model 名稱屬於哪個 family（providers.yaml 的 model_families，#573）
  setting(p, name)                           provider 設定裡某個鍵的字串值（例如 api_key_env：環境變數的名稱）

依序檢查三項，任一不符就不能送（原因寫明是哪一項）：
  1. provider 存在且 enabled: true；
  2. allowed_data_classes 包含 data_class；
  3. confidential／pii 只能送 rotation.sensitive_data_providers 列出的地端／內網 provider。
     這是 allowed_data_classes 之外的第二道硬防線：就算有人誤把某雲端 provider 的 allowed_data_classes 開到 pii，
     這裡仍會擋下（與 prepare_comparison.py 的判定對齊，不只靠逐一維護每個 provider 的清單）。
本模組不替內容判定分級、也不降級；分級由呼叫端決定。data_class 為 None（未分類）一律不能送。
使用者：scripts/review_provider.py（多模型審查）、scripts/g6_redteam_provider.py（G6 redteam 評分，#356）、
scripts/g4_review.py 與 scripts/prepare_comparison.py（只讀設定，#537）。

  python3 scripts/vibesec_providers.py selftest
"""
from __future__ import annotations
import ipaddress, pathlib, sys, urllib.parse

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from target_profile import _UniqueKeyLoader

ROOT = pathlib.Path(__file__).resolve().parent.parent
SENSITIVE_CLASSES = ("confidential", "pii")
BUDGET_KEYS = ("max_calls_per_run", "max_calls_per_finding")

# 本機覆寫檔（.gitignore，#537）：只能改 providers.yaml 已有的 provider，頂層只能有 providers（rotation 因此改不到）。
# 哪個 provider 收哪些分級只由 providers.yaml 決定（規則 7）：provider 之後若新增其他決定分級的鍵，要一併加進這裡。
LOCAL_OVERRIDE = "config/providers.local.yaml"
OVERRIDE_FORBIDDEN_KEYS = ("allowed_data_classes",)

# 範例佔位網域：RFC 2606／6761 保留給文件與測試的網域（任一標籤是 example，或頂級網域是 invalid、test），
# 以及 RFC 5737 的文件用 IP 區段。都不會連到真的主機
PLACEHOLDER_LABEL = "example"
PLACEHOLDER_TLDS = ("invalid", "test")
PLACEHOLDER_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def project_class(level: str) -> str:
    """所有專案資料至少為 confidential，pii 維持原級。"""
    if level not in ("public", "internal", "confidential", "pii"):
        raise ValueError("未知的專案資料分級")
    return "pii" if level == "pii" else "confidential"


def load_config(root: pathlib.Path = ROOT) -> dict:
    """config/providers.yaml 的內容，合併 root 下不入版控的 config/providers.local.yaml（有的話，#537）。
    檔案讀不到、不是 YAML 物件、覆寫檔有問題（override_problems），或覆寫檔改到的 provider 合併後啟用中、
    卻仍是範例佔位網域（例如只寫了 enabled: true）→ 拋例外（呼叫端決定 fail-closed 的方式）。
    版控中 providers.yaml 本身的佔位網域由 validate 檢查（config_problems）；測試以佔位網域搭配假的傳輸層是正當用法。"""
    data = yaml.load((root / "config/providers.yaml").read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    if not isinstance(data, dict) or not isinstance(data.get("providers"), dict):
        raise ValueError("config/providers.yaml 必須是含 providers 物件的 YAML")
    path = root / LOCAL_OVERRIDE
    if path.exists():
        try:
            doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
        except yaml.YAMLError as e:
            raise ValueError(f"{LOCAL_OVERRIDE} 不是有效的 YAML（{type(e).__name__}）：不採用任何覆寫") from None
        problems = override_problems(doc, data)
        if problems:
            raise ValueError(f"{LOCAL_OVERRIDE}：{'；'.join(problems)}（不採用任何覆寫，AGENTS.md 規則 7）")
        data = {**data, "providers": {name: (dict(p, **doc["providers"][name]) if name in doc["providers"] else p)
                                      for name, p in data["providers"].items()}}
        problems = config_problems({"providers": {n: data["providers"][n] for n in doc["providers"] if n in data["providers"]}})
        if problems:
            raise ValueError(f"{LOCAL_OVERRIDE}：{'；'.join(problems)}（不採用任何覆寫）")
    return data


def override_tracked(root: pathlib.Path) -> bool:
    """覆寫檔是否被 git 追蹤（validate 用：被追蹤就會進到受信任樹與公開 repo）。檔案不存在 → False；
    存在但 git 無法回答（不是 git 工作樹、git 缺席）→ 拋 OSError（呼叫端記錯誤，不當成沒追蹤）。"""
    import subprocess
    if not (root / LOCAL_OVERRIDE).exists():
        return False
    r = subprocess.run(["git", "-C", str(root), "ls-files", "--", LOCAL_OVERRIDE], capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        raise OSError(f"git ls-files 失敗（exit {r.returncode}）")
    return bool(r.stdout.strip())


def override_problems(doc, base: dict) -> list[str]:
    """覆寫檔的問題（空清單 ＝ 可以合併）。base 是 providers.yaml 的內容。"""
    if not isinstance(doc, dict):
        return ["必須是 YAML 物件（providers: {<名稱>: {<鍵>: <值>}}）"]
    out = [f"只能有 providers 一個鍵，不得有 {k}" for k in doc if k != "providers"]
    providers = doc.get("providers")
    if not isinstance(providers, dict):
        return out + ["providers 必須是物件"]
    for name, p in providers.items():
        if name not in base["providers"]:
            out.append(f"{name!r} 不在 config/providers.yaml（覆寫檔只能改既有的 provider）")
        elif not isinstance(p, dict):
            out.append(f"{name!r} 的設定必須是物件")
        else:
            if name in (base.get("rotation") or {}).get("sensitive_data_providers", []):
                for key in ("kind", "base_url", "region", "aws_region", "endpoint_url",
                            "api_key_env", "aws_profile_env"):
                    if key in p:
                        out.append(f"敏感 provider {name!r} 的 {key} 只採用受信任設定")
            out += [f"{name!r} 不得覆寫 {k}（只由 config/providers.yaml 決定）" for k in OVERRIDE_FORBIDDEN_KEYS if k in p]
    return out


def is_placeholder_url(url) -> bool:
    """url 的主機是範例佔位網域（例如 llm.example.internal、example.com、a.invalid、192.0.2.10）。"""
    if not isinstance(url, str) or not url:
        return False
    host = (urllib.parse.urlsplit(url).hostname or "").rstrip(".")   # 尾端的點（FQDN 寫法）不影響判斷
    try:
        return any(ipaddress.ip_address(host) in net for net in PLACEHOLDER_NETS)
    except ValueError:
        pass
    labels = host.split(".")
    return PLACEHOLDER_LABEL in labels or labels[-1] in PLACEHOLDER_TLDS


def config_problems(config: dict) -> list[str]:
    """providers 設定的問題：enabled: true 的 provider 用範例佔位網域（validate 檢查版控中的檔案；load_config 檢查覆寫檔改到的 provider，#537）。"""
    return [f"provider {name!r} 是 enabled: true，但 base_url 是範例佔位網域（{p.get('base_url')}）："
            f"請以受信任的 config/providers.yaml 設定核准端點（#708）"
            for name, p in (config.get("providers") or {}).items()
            if isinstance(p, dict) and p.get("enabled") is True and is_placeholder_url(p.get("base_url"))]


def model_family(config: dict, model) -> str | None:
    """紀錄的 model 名稱屬於哪個 family（#573）：依 config 的 model_families（family → 正規表示式清單，不分大小寫，
    以 re.search 比對）。恰好符合一個 family 才回傳；model 不是非空字串、沒有任何樣式符合、同時符合多個 family、
    model_families 讀不到或樣式寫錯 → None（無法核對，呼叫端不得憑 provider 的 family 標籤計入）。"""
    import re
    table = config.get("model_families") if isinstance(config, dict) else None
    if not isinstance(model, str) or not model.strip() or not isinstance(table, dict):
        return None
    hits = set()
    for family, patterns in table.items():
        try:
            if any(re.search(p, model, re.I) for p in (patterns if isinstance(patterns, list) else [])):
                hits.add(family)
        except (re.error, TypeError):
            return None
    return hits.pop() if len(hits) == 1 else None


def setting(p: dict, name: str) -> str:
    """provider 設定裡某個鍵的字串值（沒有則空字串）。
    要寫出「哪個環境變數沒設定」時用它：直接用 p.get("api_key_env") 組字串，CodeQL 依字面上的 api_key
    把它判成 password（#230 PR C；#356 在 g6_redteam_provider 再次遇到）。值只是環境變數的名稱，不是金鑰；
    由本函式取出、存進中性名稱的變數，config/providers.yaml 的設定鍵不變。"""
    return str(p.get(name) or "")


def rotation_budget(config: dict) -> tuple[dict[str, int] | None, str | None]:
    """讀取 config/providers.yaml 的 rotation.budget（#435）。
    max_calls_per_run 與 max_calls_per_finding 都必須是正整數（>= 1）；缺漏或不合法 → (None, 原因)，不套預設值（AGENTS.md 規則 2）。"""
    rot = config.get("rotation") if isinstance(config, dict) else None
    raw = rot.get("budget") if isinstance(rot, dict) else None
    if not isinstance(raw, dict):
        return None, "config/providers.yaml 缺少 rotation.budget"
    bad = [k for k in BUDGET_KEYS
           if not (isinstance(raw.get(k), int) and not isinstance(raw.get(k), bool) and raw.get(k) >= 1)]
    extra = sorted(str(k) for k in raw if k not in BUDGET_KEYS)
    if bad or extra:
        why = []
        if bad:
            why.append("、".join(bad) + " 缺席或不是正整數")
        if extra:
            why.append("多出 " + "、".join(extra))
        return None, "config/providers.yaml 的 rotation.budget 不合法（" + "；".join(why) + "）"
    return {k: raw[k] for k in BUDGET_KEYS}, None


def may_send(config: dict, name: str, data_class: str | None) -> tuple[bool, str | None]:
    """data_class 的內容能不能送給 provider name；不能 → (False, 原因)。原因文字沿用 review_provider 的 note（行為不變）。"""
    p = (config.get("providers") or {}).get(name)
    if not isinstance(p, dict):
        return False, f"providers.yaml 沒有 provider {name!r}（未送出任何內容）"
    if data_class is None:
        return False, f"內容未分類：依 AGENTS.md 規則 7 不送 {name}（未送出任何內容）"
    if p.get("enabled") is not True:
        return False, "provider 未啟用（enabled: false）"
    allowed = p.get("allowed_data_classes") or []
    if not isinstance(allowed, list) or data_class not in allowed:
        return False, f"no provider allowed for data_class={data_class}：{name} 只收 {allowed}（未送出任何內容）"
    sensitive = (config.get("rotation") or {}).get("sensitive_data_providers")
    if data_class in SENSITIVE_CLASSES and (not isinstance(sensitive, list) or name not in sensitive):
        return False, (f"data_class={data_class} 只能送 rotation.sensitive_data_providers；{name} 不在清單"
                       "（未送出任何內容，AGENTS.md 規則 7）")
    return True, None


def connects_directly(config: dict, name: str) -> bool:
    """送往 provider name 的請求是否不經環境變數（http_proxy／https_proxy）指定的 proxy（#570，AGENTS.md 規則 7）。
    兩種情況直連：rotation.sensitive_data_providers 列出的 provider（能收 confidential／pii，內容不得經過第三方），
    以及 base_url 是純 HTTP 的端點（經 proxy 時審查包與金鑰是明文）。其餘（HTTPS 的雲端 provider）照常使用環境的 proxy。
    查不到 provider 設定 → 直連：寧可連不上，也不把內容交給 proxy。"""
    p = (config.get("providers") or {}).get(name)
    if not isinstance(p, dict):
        return True
    sensitive = set((config.get("rotation") or {}).get("sensitive_data_providers") or [])
    return name in sensitive or urllib.parse.urlsplit(str(p.get("base_url") or "")).scheme.lower() == "http"


def selftest() -> list[str]:
    fails: list[str] = []
    cloud = {"enabled": True, "allowed_data_classes": ["public", "internal"]}
    cfg = {"providers": {"cloud": cloud, "off": {**cloud, "enabled": False}, "noenable": {"allowed_data_classes": ["internal"]},
                         "pub": {**cloud, "allowed_data_classes": ["public"]},
                         "leaky": {**cloud, "allowed_data_classes": ["public", "internal", "confidential", "pii"]},
                         "onprem": {**cloud, "allowed_data_classes": ["public", "internal", "confidential", "pii"]}},
           "rotation": {"sensitive_data_providers": ["onprem"]}}
    for name, dc, want, needle in [
        ("cloud", "internal", True, None),
        ("cloud", "public", True, None),
        ("cloud", None, False, "未分類"),
        ("off", "internal", False, "enabled: false"),
        ("noenable", "internal", False, "enabled: false"),   # 沒寫 enabled → 視為未啟用
        ("pub", "internal", False, "只收"),
        ("cloud", "confidential", False, "只收"),
        ("leaky", "pii", False, "sensitive_data_providers"),   # allowed_data_classes 誤開到 pii 仍要擋下
        ("onprem", "pii", True, None),
        ("missing", "internal", False, "沒有 provider"),
    ]:
        ok, why = may_send(cfg, name, dc)
        if ok is not want or (needle is None) != (why is None) or (needle and needle not in (why or "")):
            fails.append(f"may_send({name}, {dc}) → {want}（原因含 {needle!r}）；得到 {ok}、{why!r}")
    try:
        real = load_config(ROOT)
        if not may_send(real, "anthropic-cloud", "internal")[0] or may_send(real, "anthropic-cloud", "pii")[0]:
            fails.append("本 repo 的 providers.yaml：anthropic-cloud 應收 internal、不收 pii")
        b, berr = rotation_budget(real)
        if b is None or berr is not None:
            fails.append(f"本 repo 的 providers.yaml 應有合法 rotation.budget（得到 {b}, {berr!r}）")
    except Exception as e:
        fails.append(f"load_config 讀不到本 repo 的 providers.yaml：{type(e).__name__}: {e}")
    for bad_cfg in ({}, {"rotation": {}}, {"rotation": {"budget": {"max_calls_per_run": 0, "max_calls_per_finding": 24}}},
                    {"rotation": {"budget": {"max_calls_per_run": True, "max_calls_per_finding": 24}}},
                    {"rotation": {"budget": {"max_calls_per_run": 400}}}):
        if rotation_budget(bad_cfg)[0] is not None:
            fails.append(f"不合法的 rotation.budget 應回傳 None：{bad_cfg}")
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "config").mkdir()
        for label, text in (("不是物件", "- a\n"), ("沒有 providers", "rotation: {}\n")):
            (pathlib.Path(d) / "config/providers.yaml").write_text(text, encoding="utf-8")
            try:
                load_config(pathlib.Path(d)); fails.append(f"load_config：{label} → 應拋例外")
            except ValueError:
                pass
    return fails


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        _fails = selftest()
        for _f in _fails:
            print(f"FAIL {_f}")
        print("selftest " + ("通過" if not _fails else f"失敗 {len(_fails)} 項"))
        sys.exit(1 if _fails else 0)
    print(__doc__)
    sys.exit(2)
