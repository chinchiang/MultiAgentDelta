#!/usr/bin/env python3
"""VibeSec 多模型審查：呼叫 config/providers.yaml 中的非 Claude Code provider，取得第二個 family 的意見（docs/09、SKILL.md 步驟 2.6）。

  python3 scripts/review_provider.py call --provider openai-cloud --role architecture \
      --data-class internal --packet packet.json --out opinion.json
  python3 scripts/review_provider.py selftest

規則：
  - 先驗證審查包的來源標記（provenance，#329、ADR 0004）：只送出 review_packet（kind=review-packet，遮罩過）或
    prepare_comparison（kind=eval-fixture，合成評測案例）產生、之後沒被改過的審查包；缺少、另一把金鑰、內容被改過、
    拿不到指紋金鑰 → state=refused（離開碼 3），note 寫明原因，不送出任何內容。標記本身不送給模型。
    指紋金鑰規則同 review_packet（vibesec_provenance.load_pepper），本工具不建立金鑰。防意外與被誘導，不防讀得到金鑰的偽造者。
  - 只送給 allowed_data_classes 包含 --data-class 的 provider；不符 → state=refused，不送出任何內容（AGENTS.md 規則 7、docs/08 §12）。
    本工具不替內容判定分級，也不降級；分級由呼叫端依 docs/08 §12 決定。
  - 金鑰只從 api_key_env 讀，不印、不寫入輸出。缺金鑰 → state=missing；逾時 → timeout；HTTP／解析失敗 → error。
    這些狀態都不是意見，呼叫端必須照實記錄（incomplete ≠ pass，規則 2），不得補假意見。
  - system prompt = config/harness/roles/<role>.md 全文（與 sub-agent 同一份）；temperature 0、JSON 輸出。
  - 回應中的 confidence／信心類欄位一律丟棄（規則 4：模型自評信心不轉成證據等級）。
  - 回應必須符合審查包要求的輸出契約：審查包的 output 要 {"opinions", "general"} 時用 review-summary，
    否則是 docs/09 §3 的單一 opinion。不是合法 JSON 或不符契約 → 重試一次，再不符 → state=error（docs/09 §1）；
    harness 不替模型改寫格式。
離開碼：0 = ran；2 = missing／timeout／error；3 = refused；4 = 參數或設定錯誤。
"""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, re, socket, subprocess, sys, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import vibesec_provenance as provenance   # noqa: E402  金鑰讀取與來源標記只有一份（#329）
import vibesec_signing                    # noqa: E402  呼叫紀錄 OpenSSH 簽章（#321、ADR 0007）

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFIDENCE_KEYS = re.compile(r"confidence|certainty|probability|信心", re.I)
VERDICTS = ("confirm", "refute", "uncertain")
DATA_CLASSES = ("public", "internal", "confidential", "pii")   # 由寬到嚴；與 providers.yaml data_classes 一致
BUDGET_EXHAUSTED_NOTE = "review budget exhausted"
_BUDGET_COUNTED_STATES = frozenset({"ran", "timeout", "error"})


def _count_budget_calls(budget_dir: pathlib.Path, finding_id: str | None) -> tuple[int, int]:
    """統計 budget_dir 內既有已嘗試呼叫紀錄（*.json）的總次數與同一 finding_id 次數（#435）。
    只計入實際送出的狀態（ran／timeout／error）；refused／missing 不計入。無法解析的 JSON 檔略過。"""
    if not budget_dir.is_dir():
        return 0, 0
    run_calls = 0
    finding_calls = 0
    for p in sorted(budget_dir.glob("*.json")):
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        payload = doc.get("payload") if isinstance(doc.get("payload"), dict) else doc
        if payload.get("state") not in _BUDGET_COUNTED_STATES:
            continue
        run_calls += 1
        if finding_id:
            if payload.get("finding_id") == finding_id:
                finding_calls += 1
            else:
                op = payload.get("opinion")
                if isinstance(op, dict):
                    if op.get("finding_id") == finding_id:
                        finding_calls += 1
                    elif any(isinstance(o, dict) and o.get("finding_id") == finding_id for o in (op.get("opinions") or [])):
                        finding_calls += 1
    return run_calls, finding_calls


class BadResponse(ValueError):
    """模型回應不是可解析的 JSON 物件：可以重試一次（與 HTTP／設定錯誤不同）。"""

try:
    import yaml
except ImportError:
    print("工具缺席：PyYAML", file=sys.stderr); sys.exit(4)
import vibesec_providers   # noqa: E402  「能不能送給這個 provider」只有一份判斷（規則 7，#356）；需要 PyYAML，放在缺席檢查之後


def load_provider(name: str, root: pathlib.Path = ROOT) -> dict:
    pv = vibesec_providers.load_config(root)["providers"]   # 含本機覆寫檔（#537）；與 may_send 讀同一份
    if name not in pv:
        raise KeyError(f"providers.yaml 沒有 provider {name!r}")
    return {"name": name, **(pv[name] or {})}


def load_role(role: str, root: pathlib.Path = ROOT) -> tuple[str, str | None]:
    text = (root / "config/harness/roles" / f"{role}.md").read_text(encoding="utf-8")
    m = re.search(r"^prompt_version:\s*(\S+)", text, re.M)
    return text, (m.group(1) if m else None)


def strip_confidence(x):
    if isinstance(x, dict):
        return {k: strip_confidence(v) for k, v in x.items() if not CONFIDENCE_KEYS.search(str(k))}
    if isinstance(x, list):
        return [strip_confidence(v) for v in x]
    return x


# 只裝 HTTP／HTTPS（與代理）handler：不支援 file:// 等其他 scheme，即使 providers.yaml 的 base_url 被改壞也讀不到本機檔案
def _opener(*first) -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    for h in (*first, urllib.request.HTTPHandler(), urllib.request.HTTPSHandler(),
              urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(h)
    return opener


_OPENER = _opener(urllib.request.ProxyHandler())   # 環境變數指定的 proxy（http_proxy／https_proxy）
# 直連（#570，規則 7）：不裝 ProxyHandler。能收 confidential／pii 的 provider 與純 HTTP 端點用它，審查包與金鑰不交給 proxy；
# 哪些 provider 直連由 vibesec_providers.connects_directly 決定
_DIRECT_OPENER = _opener()
DIRECT = "_connects_directly"   # _call 寫進 provider 設定的內部鍵；providers.yaml 裡的同名鍵不採用
MAX_RESPONSE_BYTES = 2 * 1024 * 1024   # 2 MiB：單次審查回應 JSON 上限，防止異常或惡意端點耗盡記憶體


def _post(url: str, headers: dict, body: dict, timeout: float, direct: bool = False,
          max_bytes: int = MAX_RESPONSE_BYTES) -> dict:
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"base_url 必須是 http(s)：{url!r}")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    with (_DIRECT_OPENER if direct else _OPENER).open(req, timeout=timeout) as r:
        raw = r.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise RuntimeError(f"回應超過大小上限（{max_bytes} bytes）")
        return json.loads(raw.decode())


def _openai(p: dict, key: str, system: str, user: str) -> tuple[dict, str | None, list[str]]:
    """Chat Completions 相容端點。部分模型不接受 temperature 或 max_tokens：遇到對應的 400 時調整一次並記在 notes。"""
    notes: list[str] = []
    body = {"model": p["model"], "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": p.get("temperature", 0), "max_tokens": p.get("max_tokens", 4096)}
    if p.get("json_mode", True):
        body["response_format"] = {"type": "json_object"}
    url = p["base_url"].rstrip("/") + "/chat/completions"
    for _ in range(3):
        try:
            d = _post(url, {"Authorization": f"Bearer {key}"}, body, p.get("timeout_seconds", 120), direct=bool(p.get(DIRECT)))
            break
        except urllib.error.HTTPError as e:
            with e:
                msg = e.read(4096).decode(errors="replace")[:500]
            if e.code == 400 and "max_tokens" in msg and "max_tokens" in body:
                body["max_completion_tokens"] = body.pop("max_tokens"); notes.append("改用 max_completion_tokens"); continue
            if e.code == 400 and "temperature" in msg and "temperature" in body:
                body.pop("temperature"); notes.append("模型不接受 temperature，改用預設值（輸出可比較性下降）"); continue
            raise RuntimeError(f"HTTP {e.code}: {msg}") from None
    else:
        raise RuntimeError("參數調整後仍失敗")
    choice = d['choices'][0]
    finish = choice.get('finish_reason')
    if finish is not None and finish != 'stop':
        # 過濾或截斷不是格式錯誤，不自動重試。 / Filtering or truncation is not a formatting retry.
        raise RuntimeError(f'Model response incomplete / 模型回應未完成: finish_reason={str(finish)[:100]}')
    try:
        return json.loads(choice["message"]["content"]), d.get("model"), notes
    except json.JSONDecodeError as e:
        raise BadResponse(f"回應不是合法 JSON（{e.msg}）") from None


def _anthropic(p: dict, key: str, system: str, user: str) -> tuple[dict, str | None, list[str]]:
    body = {"model": p["model"], "system": system, "max_tokens": p.get("max_tokens", 4096),
            "temperature": p.get("temperature", 0), "messages": [{"role": "user", "content": user + "\n\n只回傳 JSON。"}]}
    d = _post(p["base_url"].rstrip("/") + "/v1/messages", {"x-api-key": key, "anthropic-version": "2023-06-01"},
              body, p.get("timeout_seconds", 120), direct=bool(p.get(DIRECT)))
    if d.get('stop_reason') not in (None, 'end_turn', 'stop_sequence'):
        raise RuntimeError('Anthropic response incomplete / 回應未完成: ' + str(d['stop_reason'])[:100])
    text = "".join(b.get("text", "") for b in d.get("content") or [] if b.get("type") == "text")
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise BadResponse("回應中沒有 JSON")
    try:
        return json.loads(m.group(0)), d.get("model"), []
    except json.JSONDecodeError as e:
        raise BadResponse(f"回應不是合法 JSON（{e.msg}）") from None


def _bedrock(p, key, system, user, env, profile=""):
    """以明確憑證或明確指名的 profile（例如 AWS SSO）呼叫 Bedrock；不使用隱含的預設憑證鏈。
    / Call Bedrock with explicit credentials or an explicitly named profile (e.g. AWS SSO), never the implicit default chain."""
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError, ConnectTimeoutError, ReadTimeoutError
    except ImportError:
        raise RuntimeError("Bedrock 需要 boto3 / Bedrock requires boto3") from None
    region = p.get("aws_region", "us-east-1")
    try:
        if profile:   # SSO token 過期 → botocore 丟 BotoCoreError 子類 → error（不改用其他身分）
            session = boto3.Session(profile_name=profile, region_name=region)
        else:
            session = boto3.Session(aws_access_key_id=key, aws_secret_access_key=env["AWS_SECRET_ACCESS_KEY"],
                                    aws_session_token=env.get("AWS_SESSION_TOKEN"), region_name=region)
        # 直連的 provider（#570）：proxies={} 讓 botocore 不讀環境變數的 proxy（None 才會去讀）
        direct = {"proxies": {}, "ignore_configured_endpoint_urls": True} if p.get(DIRECT) else {}
        client = session.client("bedrock-runtime", config=Config(connect_timeout=15,
                                read_timeout=p.get("timeout_seconds", 120), retries={"max_attempts": 0}, **direct))
        inference = {"maxTokens": p.get("max_tokens", 4096), "temperature": p.get("temperature", 0)}
        if inference["temperature"] is None:   # providers.yaml 明寫 temperature: null → 不送（部分新模型已不接受此參數）
            del inference["temperature"]
        response = client.converse(modelId=p["model"], system=[{"text": system}],
                                  messages=[{"role": "user", "content": [{"text": user + "\nReturn only JSON."}]}],
                                  inferenceConfig=inference)
    except (ConnectTimeoutError, ReadTimeoutError):
        raise TimeoutError("Bedrock timeout") from None
    except ClientError as e:
        raise RuntimeError("Bedrock: " + str(e.response.get("Error", {}).get("Code", "ClientError"))) from None
    except BotoCoreError as e:
        raise RuntimeError("Bedrock: " + type(e).__name__) from None
    if response.get('stopReason') not in (None, 'end_turn', 'stop_sequence'):
        raise RuntimeError('Bedrock response incomplete / 回應未完成: ' + str(response['stopReason'])[:100])
    text = "".join(part.get("text", "") for part in response.get("output", {}).get("message", {}).get("content", []))
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        raise BadResponse("Bedrock 回應缺少 JSON / Bedrock response lacks JSON")
    try:
        opinion = json.loads(match[0])
    except json.JSONDecodeError:
        raise BadResponse("Bedrock JSON 格式錯誤 / Invalid Bedrock JSON") from None
    return opinion, p["model"], ["AWS Bedrock " + region, "usage=" + json.dumps(response.get("usage", {}))]


def output_contract(packet: dict) -> str:
    """審查包要求的輸出形狀：明列 output_contract 優先；output 說明要 general 摘要者為 review-summary。"""
    if packet.get("output_contract") in ("review-summary", "finding-opinion"):
        return packet["output_contract"]
    out = packet.get("output")
    return "review-summary" if isinstance(out, str) and '"general"' in out else "finding-opinion"


def contract_errors(opinion, contract: str) -> list[str]:
    """回應不符輸出契約的原因（空 = 符合）。只檢查形狀，不判斷內容對錯。"""
    if not isinstance(opinion, dict):
        return ["回應不是 JSON 物件"]
    errs = []
    if contract == "review-summary":
        ops = opinion.get("opinions")
        if not isinstance(ops, list):
            errs.append("缺 opinions 陣列")
        else:
            for i, o in enumerate(ops):   # 每則意見都要有 verdict／rationale／cited_evidence（第四次審視 S-13）
                sub = contract_errors(o, "finding-opinion")
                if sub:
                    errs.append(f"opinions[{i}]：" + "；".join(sub)); break
        g = opinion.get("general")
        if not isinstance(g, dict) or not isinstance(g.get("summary"), str) or not isinstance(g.get("concerns"), list):
            errs.append("缺 general.summary 或 general.concerns")
        else:
            for i, c in enumerate(g["concerns"]):
                if not isinstance(c, dict) or not isinstance(c.get("title"), str) or not isinstance(c.get("cited_evidence"), list):
                    errs.append(f"general.concerns[{i}] 缺 title 或 cited_evidence"); break
        return errs
    if opinion.get("verdict") not in VERDICTS:
        errs.append("verdict 必須是 " + "／".join(VERDICTS))
    if not isinstance(opinion.get("rationale"), str):
        errs.append("缺 rationale")
    ev = opinion.get("cited_evidence")
    if not isinstance(ev, list):
        errs.append("cited_evidence 必須是陣列")
    elif not ev and opinion.get("verdict") != "uncertain":
        errs.append("cited_evidence 為空時 verdict 只能是 uncertain（docs/09 §3）")
    return errs


def redact_key(value, key):
    """供應商可能在正常或被拒絕的回應反射認證資訊；所有回傳路徑都遮罩。"""
    if not key:
        return value
    if isinstance(value, str):
        return value.replace(key, "[REDACTED sha256:" + hashlib.sha256(key.encode()).hexdigest() + "]")
    if isinstance(value, list):
        return [redact_key(item, key) for item in value]
    if isinstance(value, dict):
        return {redact_key(k, key): redact_key(v, key) for k, v in value.items()}
    return value


NO_ENV_VAR_SETTING = "providers.yaml 沒有設定 api_key_env"   # 以前 note 會寫成「None 未設定」


def _sign_call_record(result: dict, requested_model, stripped_packet: dict | None, signing_key: pathlib.Path | None,
                      finding_id: str | None = None) -> dict:
    """為 missing 以外的呼叫結果產生並簽章呼叫紀錄（#321、ADR 0007）。"""
    if result.get("state") == "missing" or signing_key is None:
        return result
    packet_sha = vibesec_signing.payload_sha256(stripped_packet) if isinstance(stripped_packet, dict) else None
    payload = {
        "schema_version": "1.0",
        "called_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provider": result.get("provider"),
        "family": result.get("family"),
        "requested_model": requested_model,
        "model": result.get("model"),
        "role": result.get("role"),
        "prompt_version": result.get("prompt_version"),
        "data_class": result.get("data_class"),
        "state": result.get("state"),
        "packet_sha256": packet_sha,
        "round": result.get("round"),
        "peer_opinions_included": result.get("peer_opinions_included"),
        "review_scope": stripped_packet.get("review_scope") if isinstance(stripped_packet, dict) else None,
        "opinion": result.get("opinion"),
    }
    if finding_id is not None:
        payload["finding_id"] = finding_id
    raw_bytes = vibesec_signing.canonical_bytes(payload)
    sig = vibesec_signing.sign(raw_bytes, signing_key)
    sha = hashlib.sha256(raw_bytes).hexdigest()
    return {**result, "call_record": {"payload": payload, "signature": sig, "namespace": vibesec_signing.NAMESPACE, "sha256": sha}}


def call(provider: str, role: str, data_class: str, packet: dict, root: pathlib.Path = ROOT, env=os.environ,
         *, budget_dir: pathlib.Path | str | None = None, finding_id: str | None = None) -> dict:
    p = load_provider(provider, root)
    names = [vibesec_providers.setting(p, "api_key_env")]
    if p.get("kind") == "bedrock":
        names += ["AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]
    result = _call(provider, role, data_class, packet, root, env, budget_dir=budget_dir, finding_id=finding_id)
    for name in names:
        result = redact_key(result, env.get(name, ""))
    return result


def _call(provider: str, role: str, data_class: str, packet: dict, root: pathlib.Path = ROOT, env=os.environ,
          *, budget_dir: pathlib.Path | str | None = None, finding_id: str | None = None) -> dict:
    p = load_provider(provider, root)
    system, prompt_version = load_role(role, root)
    requested_model = p.get("model")
    try:
        signing_key: pathlib.Path | None = vibesec_signing.find_signing_key(env)
        signing_err: str | None = None
    except vibesec_signing.SigningKeyUnavailable as e:
        signing_key, signing_err = None, str(e)
    # 來源標記（#329、ADR 0004）：只送出 review_packet（遮罩過）或 prepare_comparison（合成評測案例）產生、之後沒被改過的審查包。
    # 先於分級判斷：呼叫端自報的分級與未遮罩的手組內容都不能讓審查包送出去（規則 7）。防意外與被誘導，不防讀得到金鑰的偽造者
    try:
        why = provenance.verify(packet, provenance.load_pepper(env))
    except provenance.PepperUnavailable as e:
        why = f"無法驗證來源標記：{e}"
    if why:
        res = {"provider": provider, "family": p.get("family"), "model": p.get("model"), "role": role,
               "prompt_version": prompt_version, "data_class": data_class, "state": "refused", "opinion": None,
               "round": None, "peer_opinions_included": None,
               "note": f"審查包沒有有效的來源標記：{why}（未送出任何內容，AGENTS.md 規則 7）"}
        return _sign_call_record(res, requested_model, None, signing_key)
    kind = packet[provenance.FIELD]["kind"]
    packet = provenance.strip(packet)   # 標記只給本機驗證用，不送給模型（verify 已確認是 JSON 物件）
    # 輪次與交叉輪意見只取自審查包（#501、#468）：review_packet 寫入、來源標記涵蓋；評測審查包沒有輪次
    round_no = packet.get("round")
    if kind == "review-packet" and (type(round_no) is not int or round_no not in (1, 2, 3)):
        res = {"provider": provider, "family": p.get("family"), "model": p.get("model"), "role": role,
               "prompt_version": prompt_version, "data_class": data_class, "state": "refused", "opinion": None,
               "round": None, "peer_opinions_included": False,
               "note": "審查包沒有有效的輪次：請以 review_packet.py build --round N 重新產生（未送出任何內容）"}
        return _sign_call_record(res, requested_model, packet, signing_key)
    peers = packet.get("peer_opinions")
    if kind == "review-packet":
        if round_no == 1 and "peer_opinions" in packet:
            res = {"provider": provider, "family": p.get("family"), "model": p.get("model"), "role": role,
                   "prompt_version": prompt_version, "data_class": data_class, "state": "refused", "opinion": None,
                   "round": round_no, "peer_opinions_included": True,
                   "note": "第 1 輪審查包不得包含 peer_opinions：第一輪不交換結論（未送出任何內容，AGENTS.md 規則 6）"}
            return _sign_call_record(res, requested_model, packet, signing_key)
        if round_no in (2, 3) and (not isinstance(peers, list) or not peers):
            res = {"provider": provider, "family": p.get("family"), "model": p.get("model"), "role": role,
                   "prompt_version": prompt_version, "data_class": data_class, "state": "refused", "opinion": None,
                   "round": round_no, "peer_opinions_included": False,
                   "note": f"第 {round_no} 輪（交叉質疑）審查包缺少非空的 peer_opinions：請以 review_packet.py build --round {round_no} --peer-opinion 重新產生（未送出任何內容）"}
            return _sign_call_record(res, requested_model, packet, signing_key)
        peer_opinions_included = round_no >= 2
    else:
        peer_opinions_included = bool(isinstance(peers, list) and peers)
    declared = packet.get("data_class")
    if declared is not None and declared not in DATA_CLASSES:
        raise ValueError(f"審查包的 data_class {declared!r} 不是 {'／'.join(DATA_CLASSES)} 之一")
    if declared is not None and DATA_CLASSES.index(declared) > DATA_CLASSES.index(data_class):
        data_class = declared   # 取較嚴格者：--data-class 不能把審查包自己宣告的分級往下降（規則 7）
    if kind == "review-packet":
        data_class = vibesec_providers.project_class(data_class)
    out = {"provider": provider, "family": p.get("family"), "model": p.get("model"), "role": role,
           "prompt_version": prompt_version, "data_class": data_class, "state": None, "opinion": None, "note": None,
           "round": round_no, "peer_opinions_included": peer_opinions_included}
    # enabled、allowed_data_classes、confidential／pii 只走 sensitive_data_providers：判斷在 vibesec_providers.may_send（#356）
    config = vibesec_providers.load_config(root)
    allowed, why = vibesec_providers.may_send(config, provider, data_class)
    eff_fid = finding_id or ((packet.get("finding") or {}).get("id") if isinstance(packet.get("finding"), dict) else None)
    if not allowed:
        return _sign_call_record({**out, "state": "refused", "note": why}, requested_model, packet, signing_key, eff_fid)
    # 審查預算（#435）：config/providers.yaml 缺 rotation.budget 或超過上限 → state=refused、不送出外部請求（規則 2）
    budget, budget_err = vibesec_providers.rotation_budget(config)
    if budget is None:
        return _sign_call_record({**out, "state": "refused",
                                  "note": f"{budget_err}（未送出任何內容，AGENTS.md 規則 2）"},
                                 requested_model, packet, signing_key, eff_fid)
    if budget_dir is not None:
        run_calls, finding_calls = _count_budget_calls(pathlib.Path(budget_dir), eff_fid)
        if run_calls >= budget["max_calls_per_run"]:
            return _sign_call_record(
                {**out, "state": "refused", "budget_exhausted": True,
                 "note": f"{BUDGET_EXHAUSTED_NOTE}：本次執行累計呼叫 {run_calls} 次已達上限 max_calls_per_run={budget['max_calls_per_run']}（未送出任何內容）"},
                requested_model, packet, signing_key, eff_fid)
        if eff_fid and finding_calls >= budget["max_calls_per_finding"]:
            return _sign_call_record(
                {**out, "state": "refused", "budget_exhausted": True,
                 "note": f"{BUDGET_EXHAUSTED_NOTE}：發現 {eff_fid} 累計呼叫 {finding_calls} 次已達上限 max_calls_per_finding={budget['max_calls_per_finding']}（未送出任何內容）"},
                requested_model, packet, signing_key, eff_fid)
    # 簽章私鑰檢查（#321、ADR 0007）：沒有私鑰 → 在送出審查包前停下，回 state=missing，不呼叫模型
    if signing_key is None:
        return {**out, "state": "missing", "note": f"簽章私鑰不可用：{signing_err}（未送出任何內容）"}
    try:
        vibesec_signing._ssh_keygen()
    except vibesec_signing.SshKeygenMissing as e:
        return {**out, "state": "missing", "note": f"{e}（未送出任何內容）"}
    p = {**p, DIRECT: vibesec_providers.connects_directly(config, provider)}   # 一律由這裡決定，蓋掉設定檔裡的同名鍵（#570）
    env_var_name = vibesec_providers.setting(p, "api_key_env")   # 環境變數的名稱，不是金鑰值
    key = env.get(env_var_name, "")
    profile = ""
    if p.get("kind") == "bedrock":
        # 明確金鑰（access key＋secret）優先；否則改用 aws_profile_env 指名的 profile；兩者皆無 → missing
        if not (key and env.get("AWS_SECRET_ACCESS_KEY")):
            profile_env_name = vibesec_providers.setting(p, "aws_profile_env")
            profile = env.get(profile_env_name, "")
            if not profile:
                need = (f"{env_var_name}＋AWS_SECRET_ACCESS_KEY" if env_var_name
                        else f"AWS_SECRET_ACCESS_KEY（{NO_ENV_VAR_SETTING}）") + (f" 或 {profile_env_name}" if profile_env_name else "")
                return {**out, "state": "missing", "note": f"{need} 未設定 / not configured"}
            key = ""
    elif not key:
        return {**out, "state": "missing", "note": f"{env_var_name} 未設定" if env_var_name else NO_ENV_VAR_SETTING}
    user = ("以下是審查包（JSON）。依你的角色說明審查，只回傳角色說明定義的 JSON。\n\n"
            + json.dumps(packet, ensure_ascii=False, indent=2))
    fn = {"openai_compatible": _openai, "anthropic": _anthropic}.get(p.get("kind"))
    if p.get("kind") == "bedrock":
        fn = lambda provider, key, system, prompt: _bedrock(provider, key, system, prompt, env, profile)
    if fn is None:
        return _sign_call_record({**out, "state": "error", "note": f"不支援的 kind {p.get('kind')!r}"}, requested_model, packet, signing_key)
    contract = output_contract(packet)
    rejected: list[str] = []
    attempts: list[dict] = []   # 被拒絕的回應原樣保存（稽核用，不採用）
    prompt = user
    for _ in range(2):   # 不符契約只重試一次（docs/09 §1）；HTTP／逾時／設定錯誤不重試
        try:
            opinion, served, notes = fn(p, key, system, prompt)
        except (socket.timeout, TimeoutError):
            return _sign_call_record({**out, "state": "timeout", "note": f"超過 {p.get('timeout_seconds', 120)} 秒"},
                                     requested_model, packet, signing_key)
        except urllib.error.URLError as e:
            st = "timeout" if isinstance(getattr(e, "reason", None), (socket.timeout, TimeoutError)) else "error"
            return _sign_call_record({**out, "state": st, "note": redact_key(str(e.reason), key)[:300]},
                                     requested_model, packet, signing_key)
        except BadResponse as e:
            opinion, problems = None, [str(e)]   # 無法解析的文字不保存（資料分級；與 #66 一致）
        except (RuntimeError, ValueError, KeyError, IndexError, TypeError, AttributeError) as e:
            return _sign_call_record({**out, "state": "error", "note": redact_key(str(e), key)[:500]},
                                     requested_model, packet, signing_key)   # key 可為空（profile 模式）
        else:
            problems = contract_errors(opinion, contract)
        if not problems:
            break
        rejected.append("、".join(problems))
        attempts.append({"problems": problems, "response": opinion})
        # temperature 0 下送出同一份內容只會得到同一個回應：重試時說明上次哪裡不符、應回什麼形狀。
        # 只補格式說明，不改審查包內容，也不替模型改寫結論。
        prompt = (user + "\n\n上一次回應不符輸出契約（" + "、".join(problems) + "），不採用。請只回傳一個 JSON 物件，"
                  + (f"形狀完全依照審查包的 output 欄位：{packet.get('output')}" if contract == "review-summary"
                     else "形狀依照角色說明的單一 opinion（verdict 為 confirm／refute／uncertain，含 rationale 與 cited_evidence）")
                  + "。審查內容由你重新判斷。")
    else:
        return _sign_call_record({**out, "state": "error", "rejected_attempts": attempts,
                                  "note": f"回應兩次都不符輸出契約 {contract}（docs/09 §1，不採用）：" + "／".join(rejected)},
                                 requested_model, packet, signing_key)
    if rejected:
        notes = [f"第 1 次回應不符輸出契約 {contract}，已附格式說明重試一次：{rejected[0]}", *notes]
    result = {**out, "state": "ran", "model": served or p.get("model"), "opinion": strip_confidence(opinion),
              "note": "；".join(notes) or None}
    if attempts:
        result["rejected_attempts"] = attempts
    return _sign_call_record(result, requested_model, packet, signing_key, eff_fid)


# ------------------------------------------------------------------ selftest
def selftest() -> list[str]:
    import http.server, tempfile, threading, time
    fails: list[str] = []
    seen: list[dict] = []
    calls: dict[str, int] = {}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append({"auth": self.headers.get("Authorization"), "body": body})
            if body["model"] == "slow":
                time.sleep(2)
            if body["model"] == "no-temp" and "temperature" in body:
                self.send_response(400); self.end_headers()
                self.wfile.write(b'{"error":{"message":"Unsupported parameter: temperature"}}'); return
            good = {"verdict": "confirm", "confidence": 0.9, "rationale": "r", "cited_evidence": ["a:1"]}
            summary = {"opinions": [], "general": {"summary": "s", "concerns": [{"title": "t", "cited_evidence": [{"kind": "code_excerpt", "ref": "a.py:1"}]}]}}
            model = body["model"]
            calls[model] = calls.get(model, 0) + 1
            if model == "flip":        # 第一次回錯形狀，第二次正確
                content = json.dumps(summary if calls[model] > 1 else good)
            elif model == "needhint":  # 決定性模型：同一份輸入永遠同一個回應，只有收到格式說明才改回正確形狀
                content = json.dumps(summary if "上一次回應不符輸出契約" in body["messages"][-1]["content"] else good)
            elif model == "bad":       # 一直回錯形狀
                content = json.dumps(good)
            elif model == "badconcern":   # concern 缺 cited_evidence
                content = json.dumps({"opinions": [], "general": {"summary": "s", "concerns": [{"title": "t"}]}})
            elif model == "norationale":
                content = json.dumps({k: v for k, v in good.items() if k != "rationale"})
            elif model == "badverdict":
                content = json.dumps({**good, "verdict": "yes"})
            elif model == "noopinions":   # 只有 general，缺 opinions
                content = json.dumps({"general": summary["general"]})
            elif model == "nojson":
                content = "not json"
            elif model == "noev":      # 沒有證據卻 confirm
                content = json.dumps({**good, "cited_evidence": []})
            elif model == "http500":
                self.send_response(500); self.end_headers(); self.wfile.write(b"boom"); return
            else:
                content = json.dumps(good)
            resp = {"model": body["model"] + "-served", "choices": [{"message": {"content": content}}]}
            try:
                self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(resp).encode())
            except BrokenPipeError:  # 逾時案例：用戶端已斷線
                pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d); (root / "config/harness/roles").mkdir(parents=True)
        (root / "config/harness/roles/architecture.md").write_text("---\nprompt_version: architecture@2026-01-01.1\n---\n角色\n")
        mk = lambda model, **kw: {"family": "openai", "kind": "openai_compatible", "base_url": base, "api_key_env": "K",
                                  "model": model, "timeout_seconds": 1, "allowed_data_classes": ["public", "internal"],
                                  "enabled": True, **kw}
        (root / "config/providers.yaml").write_text(yaml.safe_dump({"providers": {
            "ok": mk("m"), "slow": mk("slow"), "notemp": mk("no-temp"), "pub": mk("m", allowed_data_classes=["public"]),
            "off": mk("m", enabled=False), "file": mk("m", base_url="file:///etc"),
            # leaky：allowed_data_classes 誤開到 pii，但不在 sensitive_data_providers → 第二道防線仍須擋下
            "leaky": mk("m", allowed_data_classes=["public", "internal", "confidential", "pii"]),
            # onprem：允許敏感分級且在 sensitive_data_providers 內 → 放行
            "onprem": mk("m", allowed_data_classes=["public", "internal", "confidential", "pii"]),
            # bed：bedrock，金鑰沒給齊時 note 只列環境變數名稱（#230 PR C）
            "bed": mk("m", kind="bedrock", api_key_env="AK", aws_profile_env="AWS_PROFILE_X"),
            "bed2": mk("m", kind="bedrock", api_key_env="AK"),   # 沒有 aws_profile_env
            "noenv": mk("m", api_key_env=None),                  # 設定漏了 api_key_env
            "bednoenv": mk("m", kind="bedrock", api_key_env=None, aws_profile_env="AWS_PROFILE_X"),
            "flip": mk("flip"), "needhint": mk("needhint"), "bad": mk("bad"), "nojson": mk("nojson"), "noopinions": mk("noopinions"), "badconcern": mk("badconcern"), "badverdict": mk("badverdict"), "norationale": mk("norationale"), "noev": mk("noev"), "http500": mk("http500")},
            "rotation": {"sensitive_data_providers": ["onprem"],
                         "budget": {"max_calls_per_run": 400, "max_calls_per_finding": 24}}}))
        # 測試用回環服務模擬已核准的地端接收者，保留負例。
        config_file = root / "config/providers.yaml"
        local = yaml.safe_load(config_file.read_text(encoding="utf-8"))
        for name, item in local["providers"].items():
            if name not in ("pub", "leaky", "onprem"):
                item["allowed_data_classes"].append("confidential")
                local["rotation"]["sensitive_data_providers"].append(name)
        config_file.write_text(yaml.safe_dump(local), encoding="utf-8")
        # 來源標記（#329）與簽章私鑰（#321）：皆以暫存測試金鑰注入，不碰真的家目錄
        from vibesec_provenance import PEPPER_ENV, seal
        PK, home = "p" * 40, str(root)
        skey = root / "test-signing-key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(skey), "-q"], check=True, timeout=30)
        skey.chmod(0o600)
        pub = pathlib.Path(str(skey) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
        signers = root / "allowed_signers"
        signers.write_text(f'selftest namespaces="{vibesec_signing.NAMESPACE}" {" ".join(pub)}\n', encoding="utf-8")
        env = {"K": "sk-secret-123", PEPPER_ENV: PK, "HOME": home, vibesec_signing.SIGNING_KEY_ENV: str(skey)}
        pk = seal({"finding": {"id": "VS-20260101-00000000"}, "round": 1}, "review-packet", PK.encode())
        # 沒有簽章私鑰 → 送出前回 missing，不連線（#321）
        n0 = len(seen)
        r_nokey = call("ok", "architecture", "internal", pk, root, {"K": "sk-secret-123", PEPPER_ENV: PK, "HOME": home})
        if r_nokey["state"] != "missing" or len(seen) != n0 or "call_record" in r_nokey:
            fails.append(f"沒有簽章私鑰 → missing 且不得連線：{r_nokey}")
        r = call("ok", "architecture", "internal", pk, root, env)
        if r["state"] != "ran" or r["opinion"].get("verdict") != "confirm": fails.append(f"正常呼叫應 ran：{r}")
        cr = r.get("call_record") or {}
        if not cr or not vibesec_signing.verify(vibesec_signing.canonical_bytes(cr["payload"]), cr["signature"], signers)[0]:
            fails.append("正常呼叫必須產出可驗證的簽章呼叫紀錄（#321）")
        if "confidence" in (r["opinion"] or {}): fails.append("confidence 欄位應被丟棄")
        if r["prompt_version"] != "architecture@2026-01-01.1" or r["model"] != "m-served": fails.append(f"prompt_version／model 記錄錯誤：{r}")
        if seen and (seen[-1]["body"].get("temperature") != 0 or seen[-1]["body"]["messages"][0]["content"] != "---\nprompt_version: architecture@2026-01-01.1\n---\n角色\n"):
            fails.append("應送 temperature 0 與完整 role prompt")
        if "sk-secret-123" in json.dumps(r): fails.append("輸出不得含金鑰")
        # 來源標記（#329）：送出的內容不含 provenance；標記無效 → refused、exit 3 的同一類，note 寫明原因，不得連線
        if seen and f'"{provenance.FIELD}"' in seen[-1]["body"]["messages"][-1]["content"]:
            fails.append("送給模型的審查包不得含 provenance")
        n = len(seen)
        secret = "AKIA" + "REPRO329EXAMPLEKEY"
        raw = {"finding": {"id": "VS-20260101-00000000", "evidence": f"aws_key = {secret}"}}   # #329 的重現情境：手組、未遮罩
        for label, packet, e, want in [
            ("手組、沒有標記", raw, env, "缺少來源標記"),
            ("審查包在標記後被改過", {**pk, "data_class": "public"}, env, "內容在標記後被改過"),
            ("另一把金鑰", seal(raw, "review-packet", b"q" * 40), env, "另一把金鑰"),
            ("拿不到指紋金鑰", pk, {"K": "sk-secret-123", "HOME": home}, "指紋金鑰"),
            ("kind 不認得", {**pk, "provenance": {**pk["provenance"], "kind": "hand-made"}}, env, "kind 不認得"),
        ]:
            r = call("ok", "architecture", "public", packet, root, e)
            if r["state"] != "refused" or want not in (r["note"] or "") or "未送出任何內容" not in (r["note"] or "") \
                    or len(seen) != n:
                fails.append(f"來源標記「{label}」→ refused、note 含「{want}」與「未送出任何內容」、不得連線（得到 {r['state']}、"
                             f"{r['note']!r}、送出 {len(seen) - n} 次）")
            n = len(seen)
        # 輪次與交叉輪意見（#501、#468）：只取自審查包、由來源標記涵蓋；review-packet 沒有有效輪次或交叉輪缺 peer_opinions → refused
        sample_peer = [{"family": "google", "round": 1, "role": "architecture", "verdict": "confirm",
                        "rationale": "缺權限檢查", "cited_evidence": ["app.py:10"]}]
        later = seal({"finding": {"id": "VS-20260101-00000000"}, "round": 2, "peer_opinions": sample_peer}, "review-packet", PK.encode())
        r = call("ok", "architecture", "internal", later, root, env)
        if r["state"] != "ran" or r.get("round") != 2 or r.get("peer_opinions_included") is not True:
            fails.append(f"第 2 輪含 peer_opinions 要通過且 peer_opinions_included=True：{r.get('state')} round={r.get('round')!r} peer={r.get('peer_opinions_included')!r}")
        r1 = call("ok", "architecture", "internal", pk, root, env)
        if r1["state"] != "ran" or r1.get("round") != 1 or r1.get("peer_opinions_included") is not False:
            fails.append(f"第 1 輪 peer_opinions_included 應為 False：{r1.get('peer_opinions_included')!r}")
        n = len(seen)
        for label, packet, want in [
            ("竄改輪次", {**later, "round": 1}, "內容在標記後被改過"),
            ("沒有輪次", seal({"finding": {}}, "review-packet", PK.encode()), "有效的輪次"),
            ("輪次超出範圍", seal({"finding": {}, "round": 4}, "review-packet", PK.encode()), "有效的輪次"),
            ("輪次是布林", seal({"finding": {}, "round": True}, "review-packet", PK.encode()), "有效的輪次"),
            ("第 1 輪夾帶 peer_opinions", seal({"finding": {}, "round": 1, "peer_opinions": sample_peer}, "review-packet", PK.encode()), "不得包含 peer_opinions"),
            ("第 2 輪缺少 peer_opinions", seal({"finding": {}, "round": 2}, "review-packet", PK.encode()), "缺少非空的 peer_opinions"),
            ("第 3 輪空 peer_opinions", seal({"finding": {}, "round": 3, "peer_opinions": []}, "review-packet", PK.encode()), "缺少非空的 peer_opinions"),
        ]:
            r = call("ok", "architecture", "internal", packet, root, env)
            if r["state"] != "refused" or want not in (r["note"] or "") or len(seen) != n:
                fails.append(f"輪次「{label}」→ refused 且不得送出（得到 {r['state']}、{r['note']!r}）")
            n = len(seen)
        r = call("ok", "architecture", "internal", seal({"finding": {}}, "eval-fixture", PK.encode()), root, env)
        if r["state"] != "ran" or r.get("round") is not None or r.get("peer_opinions_included") is not False:
            fails.append("評測審查包沒有輪次：照常送出、round 為 null、peer_opinions_included 為 False")
        n = len(seen)
        r = call("pub", "architecture", "internal", pk, root, env)
        if r["state"] != "refused" or len(seen) != n: fails.append("分級不允許 → refused 且不得送出")
        r = call("off", "architecture", "public", pk, root, env)
        if r["state"] != "refused" or len(seen) != n: fails.append("未啟用 → refused 且不得送出")
        # 敏感分級第二道防線：allowed_data_classes 誤開到 pii 的雲端 provider 仍須被 sensitive_data_providers 擋下
        r = call("leaky", "architecture", "pii", pk, root, env)
        if r["state"] != "refused" or "sensitive_data_providers" not in (r["note"] or "") or len(seen) != n:
            fails.append(f"pii + 不在 sensitive_data_providers → refused 且不得送出：{r}")
        r = call("leaky", "architecture", "confidential", pk, root, env)
        if r["state"] != "refused" or len(seen) != n: fails.append("confidential + 不在 sensitive 清單 → refused")
        r = call("ok", "architecture", "internal", pk, root, {PEPPER_ENV: PK, "HOME": home, vibesec_signing.SIGNING_KEY_ENV: str(skey)})
        if r["state"] != "missing" or len(seen) != n: fails.append("缺金鑰 → missing 且不得送出")
        # note 只含環境變數的名稱、不含金鑰值（#230 PR C；CodeQL 曾把這條 note 判成 password）
        if r["note"] != "K 未設定": fails.append("缺金鑰 → note 寫出環境變數名稱 K")
        r = call("bed", "architecture", "internal", pk, root, {"AK": "AKIA-only-value-987", PEPPER_ENV: PK, "HOME": home, vibesec_signing.SIGNING_KEY_ENV: str(skey)})
        if r["state"] != "missing" or len(seen) != n or "AKIA-only-value-987" in json.dumps(r) \
                or r["note"] != "AK＋AWS_SECRET_ACCESS_KEY 或 AWS_PROFILE_X 未設定 / not configured":
            fails.append("bedrock 金鑰沒給齊 → missing，note 只列環境變數名稱、不含金鑰值，且不得送出")
        r = call("bed2", "architecture", "internal", pk, root, {"AK": "AKIA-only-value-987", PEPPER_ENV: PK, "HOME": home, vibesec_signing.SIGNING_KEY_ENV: str(skey)})
        if r["note"] != "AK＋AWS_SECRET_ACCESS_KEY 未設定 / not configured":
            fails.append("bedrock 沒有 aws_profile_env → note 不列 profile")
        r = call("noenv", "architecture", "internal", pk, root, env)
        if r["state"] != "missing" or r["note"] != "providers.yaml 沒有設定 api_key_env":
            fails.append("設定漏了 api_key_env → missing，note 說明是設定缺漏（不是「None 未設定」）")
        r = call("bednoenv", "architecture", "internal", pk, root, env)
        if r["state"] != "missing" or r["note"] != \
                "AWS_SECRET_ACCESS_KEY（providers.yaml 沒有設定 api_key_env） 或 AWS_PROFILE_X 未設定 / not configured":
            fails.append("bedrock 設定漏了 api_key_env → missing，note 說明是設定缺漏（不是「None＋…」）")
        # call() 最後一道防線：_call 的結果不論哪個欄位帶出金鑰值，都要再遮一次（api_key_env 與 bedrock 的 AWS 金鑰）
        g = globals(); real_call = g["_call"]
        g["_call"] = lambda *a, **kw: {"note": "x sk-secret-123 y", "opinion": {"k": ["AWS-S3CRET-v", "tok-SESS-1"]}}
        try:
            r = call("bed", "architecture", "internal", pk, root,
                     {"AK": "sk-secret-123", "AWS_SECRET_ACCESS_KEY": "AWS-S3CRET-v", "AWS_SESSION_TOKEN": "tok-SESS-1", PEPPER_ENV: PK, "HOME": home})
            if any(v in json.dumps(r) for v in ("sk-secret-123", "AWS-S3CRET-v", "tok-SESS-1")):
                fails.append("call() 要把結果裡的金鑰值（api_key_env、AWS secret、session token）再遮一次")
        finally:
            g["_call"] = real_call
        # 在 sensitive_data_providers 內且 allowed_data_classes 含 pii → 放行（確認第二道防線不會誤擋合法路徑）
        r = call("onprem", "architecture", "pii", pk, root, env)
        if r["state"] != "ran": fails.append(f"pii + 在 sensitive_data_providers 且允許 → ran：{r}")
        r = call("slow", "architecture", "internal", pk, root, env)
        if r["state"] != "timeout": fails.append(f"逾時 → timeout：{r}")
        r = call("file", "architecture", "internal", pk, root, env)
        if r["state"] != "error" or "http" not in (r["note"] or ""): fails.append(f"file:// base_url → error：{r}")
        r = call("notemp", "architecture", "internal", pk, root, env)
        if r["state"] != "ran" or "temperature" not in (r["note"] or ""): fails.append(f"不接受 temperature → 調整後 ran 並註記：{r}")
        # 輸出契約：G4 審查包要 {opinions, general}；不符重試一次，再不符 error，不改寫模型輸出
        g4 = seal({"findings": [], "round": 1, "output": '回傳 {"opinions": [], "general": {"summary": "…", "concerns": []}}'}, "review-packet", PK.encode())
        r = call("flip", "architecture", "internal", g4, root, env)
        if r["state"] != "ran" or calls.get("flip") != 2 or "重試一次" not in (r["note"] or "") or "general" not in (r["opinion"] or {}):
            fails.append(f"第一次形狀不符 → 重試一次後 ran 並註記：{r}")
        n = len(seen)
        r = call("needhint", "architecture", "internal", g4, root, env)
        retry_msg = seen[-1]["body"]["messages"][-1]["content"] if len(seen) == n + 2 else ""
        if r["state"] != "ran" or "general" not in (r["opinion"] or {}) or g4["output"] not in retry_msg:
            fails.append(f"重試要附上不符原因與審查包的 output 形狀，決定性模型才會改正：{r}")
        if [a["response"] for a in r.get("rejected_attempts") or []] != [{"verdict": "confirm", "confidence": 0.9, "rationale": "r", "cited_evidence": ["a:1"]}]:
            fails.append(f"被拒絕的回應要原樣保存在 rejected_attempts：{r.get('rejected_attempts')}")
        if seen[n]["body"]["messages"][-1]["content"] not in retry_msg or "上一次回應不符輸出契約" in seen[n]["body"]["messages"][-1]["content"]:
            fails.append("第一次送出不含格式說明；重試保留完整審查包並附加說明")
        r = call("bad", "architecture", "internal", g4, root, env)
        if r["state"] != "error" or calls.get("bad") != 2 or r["opinion"] is not None or "兩次" not in (r["note"] or ""):
            fails.append(f"兩次形狀都不符 → error、不採用意見、只重試一次：{r}")
        if len(r.get("rejected_attempts") or []) != 2:
            fails.append(f"兩次都不符時兩個回應都要保存：{r.get('rejected_attempts')}")
        r = call("ok", "architecture", "internal", g4, root, env)
        if r["state"] != "error": fails.append(f"G4 審查包收到單一 opinion 形狀 → 不符契約：{r}")
        r = call("noopinions", "architecture", "internal", g4, root, env)
        if r["state"] != "error" or "opinions" not in (r["note"] or ""): fails.append(f"缺 opinions 陣列 → 不符契約：{r}")
        r = call("badconcern", "architecture", "internal", g4, root, env)
        if r["state"] != "error" or "concerns[0]" not in (r["note"] or ""): fails.append(f"concern 缺 cited_evidence → 不符契約：{r}")
        r = call("badverdict", "architecture", "internal", pk, root, env)
        if r["state"] != "error" or "verdict" not in (r["note"] or ""): fails.append(f"verdict 不在 confirm／refute／uncertain → 不符契約：{r}")
        r = call("norationale", "architecture", "internal", pk, root, env)
        if r["state"] != "error" or "rationale" not in (r["note"] or ""): fails.append(f"缺 rationale → 不符契約：{r}")
        r = call("nojson", "architecture", "internal", pk, root, env)
        if r["state"] != "error" or calls.get("nojson") != 2 or "JSON" not in (r["note"] or ""):
            fails.append(f"不是 JSON → 重試一次後 error：{r}")
        if [a["response"] for a in r.get("rejected_attempts") or []] != [None, None]:
            fails.append(f"不是 JSON 的回應記為 None（不保存無法解析的文字）：{r.get('rejected_attempts')}")
        r = call("noev", "architecture", "internal", pk, root, env)
        if r["state"] != "error" or "uncertain" not in (r["note"] or ""): fails.append(f"沒有證據卻 confirm → 不符契約：{r}")
        r = call("http500", "architecture", "internal", pk, root, env)
        if r["state"] != "error" or calls.get("http500") != 1: fails.append(f"HTTP 錯誤不重試：{r}／{calls.get('http500')}")
        if output_contract({"output_contract": "finding-opinion", **g4}) != "finding-opinion": fails.append("明列 output_contract 優先")
    srv.shutdown()
    srv.server_close()
    # 本 repo 的 providers.yaml（#537）：內網 provider 預設停用 → confidential 審查包 refused、不連線；
    # 提供本機覆寫檔後通過分級判斷（沒有金鑰 → missing，同樣不連線）。能收 confidential 的集合與修改前相同
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d); (root / "config/harness/roles").mkdir(parents=True)
        (root / "config/harness/roles/architecture.md").write_text("---\nprompt_version: architecture@2026-01-01.1\n---\n角色\n")
        (root / "config/providers.yaml").write_text((ROOT / "config/providers.yaml").read_text(encoding="utf-8"), encoding="utf-8")
        from vibesec_provenance import PEPPER_ENV, seal
        PK = "p" * 40
        env = {PEPPER_ENV: PK, "HOME": str(root)}   # 不給任何 provider 金鑰：通過分級判斷的也停在 missing、不連線
        pk = seal({"finding": {"id": "VS-20260101-00000000"}, "data_class": "confidential", "round": 1}, "review-packet", PK.encode())
        receivers = lambda: sorted(n for n in vibesec_providers.load_config(root)["providers"]
                                   if call(n, "architecture", "confidential", pk, root, env)["state"] != "refused")
        before = receivers()
        if before != ["lmstudio-local"]:
            fails.append(f"沒有覆寫檔：只有 lmstudio-local 能收 confidential（得到 {before}）")
        r = call("intranet-glm", "architecture", "confidential", pk, root, env)
        if r["state"] != "refused" or "enabled: false" not in (r["note"] or ""):
            fails.append(f"沒有覆寫檔：intranet-glm → refused（enabled: false）（得到 {r['state']}、{r['note']!r}）")
        trusted = yaml.safe_load((root / "config/providers.yaml").read_text(encoding="utf-8"))
        for name in ("intranet-glm", "intranet-deepseek"):
            trusted["providers"][name]["base_url"] = "https://llm.corp.override-host.net/v1"
        (root / "config/providers.yaml").write_text(yaml.safe_dump(trusted), encoding="utf-8")
        (root / "config/providers.local.yaml").write_text(yaml.safe_dump({"providers": {
            "intranet-glm": {"enabled": True},
            "intranet-deepseek": {"enabled": True}}}), encoding="utf-8")
        after = receivers()
        if after != ["intranet-deepseek", "intranet-glm", "lmstudio-local"]:
            fails.append(f"有覆寫檔：能收 confidential 的應與修改前相同（intranet-deepseek、intranet-glm、lmstudio-local），得到 {after}")
    return fails


def main(argv: list[str]) -> int:
    if argv[1:2] == ["selftest"]:
        try:
            fails = selftest()
        except Exception as e:   # 紅燈要是 FAIL、不是崩潰：前面的呼叫失敗時，後面的檢查可能取不到資料；只印例外型別（訊息可能含金鑰）
            fails = [f"selftest 中途拋出 {type(e).__name__}，後面的檢查沒有跑完"]
        for f in fails: print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["call"])
    ap.add_argument("--provider", required=True)
    ap.add_argument("--role", required=True, choices=["architecture", "appsec", "identity-authz", "supplychain-cicd"])
    ap.add_argument("--data-class", required=True, choices=["public", "internal", "confidential", "pii"])
    ap.add_argument("--packet", required=True, help="審查包 JSON 檔")
    ap.add_argument("--round", dest="round_no", type=int, choices=(1, 2, 3), help="選填：核對審查包內的輪次（1–3）")
    ap.add_argument("--call-record-dir", default="reports/raw/G4/calls", help="簽章呼叫紀錄輸出目錄（預設 reports/raw/G4/calls）")
    ap.add_argument("--budget-dir", help="選填：累計呼叫次數的目錄（預設沿用 --call-record-dir，#435）")
    ap.add_argument("--finding-id", help="選填：本次審查的 finding ID，用於 max_calls_per_finding 累計（#435）")
    ap.add_argument("--out", help="輸出檔；省略則印到 stdout")
    a = ap.parse_args(argv[1:])
    try:
        packet = json.loads(pathlib.Path(a.packet).read_text(encoding="utf-8"))
        if a.round_no is not None and packet.get("round") is not None and packet.get("round") != a.round_no:
            raise ValueError(f"--round {a.round_no} 與審查包輪次 {packet.get('round')!r} 不符")
        bdir = a.budget_dir if a.budget_dir is not None else (a.call_record_dir or (str(pathlib.Path(a.out).parent) if a.out else None))
        res = call(a.provider, a.role, a.data_class, packet, budget_dir=bdir, finding_id=a.finding_id)
    except (OSError, ValueError, KeyError) as e:
        print(f"設定錯誤：{e}", file=sys.stderr); return 4
    if res.get("call_record") and a.call_record_dir:
        cr_dir = pathlib.Path(a.call_record_dir)
        cr_dir.mkdir(parents=True, exist_ok=True)
        cr_path = cr_dir / f"{res['call_record']['sha256']}.json"
        cr_path.write_text(json.dumps(res["call_record"], ensure_ascii=False, indent=2), encoding="utf-8")
        res["call_record_path"] = str(cr_path)
    text = json.dumps(res, ensure_ascii=False, indent=2)
    if a.out:
        pathlib.Path(a.out).write_text(text, encoding="utf-8")
    print(text if not a.out else f"{res['provider']} {res['state']}" + (f"：{res['note']}" if res["note"] else ""))
    return {"ran": 0, "refused": 3}.get(res["state"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
