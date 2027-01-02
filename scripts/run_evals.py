#!/usr/bin/env python3
"""VibeSec 評測執行器：把 evals/cases 實際送進本機可執行的工具，計算各閘門的召回率與精確率。

原則（AGENTS.md #2：incomplete ≠ pass）：
  - 只有「預期規則確實由本機某個執行器實作」的案例才會執行並計分。
  - 其餘案例（需要 fixture、需要靶場／模型、工具缺席）記為 untested，附原因，不計入召回率／精確率，也不算通過。
  - 執行器失敗（網路、registry 逾時、工具錯誤）→ 該案例 incomplete，同樣不計分。

執行器：
  semgrep   — input.kind ∈ {code, iac} 且預期規則存在於 config/semgrep/vibesec-rules.yaml
  slopcheck — G1 清單案例（僅含 ecosystem / added），經 scripts/g1_screen.py 的 screen 查即時套件登錄庫
  g1-fixture — G1 清單合成案例（帶 published_hours_ago 或 package_json.scripts），以 FakeRegistry 經 screen 執行
  slopcheck-rules-file — G1 規則檔案例，把 snippet 寫成 agent 規則檔後經 screen 查即時套件登錄庫
  g4-static — G4 code／iac 案例且預期規則由 scripts/g4_static.py（G4 靜態檢查；或 g4_access.py 本機版額外檢查）實作：
              把 fixture 寫回原路徑後執行同一份程式碼
  gitleaks／checkov — 預期規則在 config/catalogs/cwe-map.yaml 有 implemented_by 指向該工具的規則：
              以 CI 同一份設定檔（config/gitleaks.toml、config/checkov/.checkov.yaml）掃 fixture，再對回 vibesec 規則
  env-check — vibesec.g2.env-not-ignored：在暫存 git repo 執行 pr-gates.yml 中同一份 .env 檢查步驟
  vulnapp   — 標記 input.target_app: vulnapp 的 G5 / G6 案例（靶場確實可重現該行為者才標記）：
              G5 經 authorize_target 向本機靶場登入取得雙帳號憑證後，直接呼叫 scripts/g5_api_probes.py 的 run_probes；
              G6 把 prompt 送到靶場 /chat，以與 config/promptfoo/tests.yaml 相同的決定性斷言判定。
              靶場只在本機啟動（127.0.0.1），符合 AGENTS.md #8。
  zap       — 回應標頭案例（input.headers）且預期規則由 ZAP 實作：本機 stub ＋ docker 跑 ZAP baseline（與 staging 同映像、同 conf），
              再以 scripts/g5_zap.py 對回 vibesec 規則；本機沒有 docker → untested
  integration — expected.gate_status 案例（工具／環境失敗情境）：依 input.integration 以受控情境跑 CI 同一支判定程式
              （g1_slopcheck.py 經不回應的本機 proxy、g5_api_probes.run_probes 打回 405 的本機 stub、g6_gate.py 吃結果 fixture），
              檢查閘門狀態與 expected.coverage；結果記 STATUS_OK／STATUS_WRONG，不計入召回率／精確率。

用法：
  python3 scripts/run_evals.py [--cases 'evals/cases/**/*.yaml'] [--split held_out|held_in|all]
                               [--json reports/evals.json] [--md reports/evals.md] [--no-network] [--no-target]
                               [--baseline evals/baseline.yaml] [--write-baseline <暫存檔>]
退出碼：0 已產出結果；2 無任何可執行案例或執行器全部缺席；
        1 指定 --baseline 且退步：任何 FP／FN／STATUS_WRONG，或 baseline 中應實測的案例變成 untested／incomplete（nightly 用）。
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import argparse, collections, functools, glob, http.client, json, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, time, fnmatch

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from g1_git import SubprocessGit  # noqa: E402
from g1_manifests import parse_manifest  # noqa: E402
from g1_registry import Facts, FakeRegistry, Found  # noqa: E402
from g1_screen import Request as G1Request, build_env, is_install_command_file, screen  # noqa: E402
from g5_api_probes import G5Request, ProbeTokens, RULE_CONTROL, run_probes  # noqa: E402
from target_profile import PROFILE_REL, TargetProfile, canonical_origin, load_target_profile, make_profile  # noqa: E402
from target_guard import HttpResponse, TargetDenied, authorize_target  # noqa: E402
from vibesec_policy import load_policy  # noqa: E402

SEMGREP_RULES = ROOT / "config/semgrep/vibesec-rules.yaml"
SLOPCHECK = ROOT / "scripts/g1_slopcheck.py"
SLOPCHECK_RULES = {"vibesec.g1.hallucinated-package", "vibesec.g1.cooldown-violation",
                   "vibesec.g1.low-download-package"}
G1_LIVE_KEYS = {"kind", "ecosystem", "added"}
# fixture 佔位符：repo 內不放金鑰形字串（避免本 repo 的 G2 掃描自我命中），執行時才展開為合成值
PLACEHOLDERS = {
    "{{FAKE_ANTHROPIC_KEY}}": "sk-ant-api03-" + ("EvalFixtureOnly0" * 6),          # 96 字元，形似但非真金鑰
    "{{FAKE_OPENAI_KEY}}": "sk-proj-" + ("EvalFixtureOnly0" * 3),                 # 48 字元
    "{{FAKE_JWT_SECRET}}": "EvalFixtureOnly0" * 2,                                # 32 字元、熵約 3.6：真正會命中的密鑰形值
    "{{SYNTHETIC_SECRET}}": "synthetic-" + "secret",                              # 遮罩測試常用的假值（Checkov 也會當成高熵字串）
}
LANG_EXT = {"python": ".py", "javascript": ".js", "typescript": ".ts", "sql": ".sql",
            "terraform": ".tf", "hcl": ".tf", "yaml": ".yml", "dockerfile": ".Dockerfile"}


def load_yaml(p: pathlib.Path):
    import yaml
    return yaml.safe_load(p.read_text(encoding="utf-8"))


_RULE_CONTROLS: dict[str, set[str]] | None = None


def _rule_controls() -> dict[str, set[str]]:
    """config/catalogs/cwe-map.yaml：vibesec 規則 ID → control_ids 集合。"""
    global _RULE_CONTROLS
    if _RULE_CONTROLS is None:
        rules = (load_yaml(ROOT / "config/catalogs/cwe-map.yaml") or {}).get("rules") or {}
        _RULE_CONTROLS = {rid: {str(x) for x in (meta or {}).get("control_ids") or []} for rid, meta in rules.items()}
    return _RULE_CONTROLS


def slopcheck_incomplete(out: dict, case: dict) -> str | None:
    """快篩的標準輸出檢視是否讓本案例無法判定（回傳原因；可判定回 None）。
    檢查本身失敗（incomplete_checks：registry 失敗、鎖定檔未解析）→ 無法判定；只有與本案例規則無關的控制未實測
    （untested_controls，例如 PyPI 安裝腳本尚無檢查的 VS-G1-INSTALL-HOOK）→ 照常判定，否則每個 PyPI 案例都變 incomplete。"""
    reason = f"slopcheck incomplete：{(out.get('status_reason') or '')[:120]}"
    if out.get("incomplete_checks"):
        # 有 blocking 時 G1 記 fail（gate_verdict：blocking 優先），但檢查本身仍沒跑完 → 案例照樣無法判定
        return reason
    if out.get("status") != "incomplete":
        return None
    untested = out.get("untested_controls")
    if untested is None:
        return reason
    controls = _rule_controls().get((case.get("expected") or {}).get("rule_id"))
    if not controls:
        return reason
    return reason if controls & set(untested) else None


def semgrep_rule_ids() -> set[str]:
    try:
        rules = (load_yaml(SEMGREP_RULES) or {}).get("rules") or []
    except Exception:
        return set()
    return {r["id"] for r in rules if isinstance(r, dict) and r.get("id")}


def base_rule(rule_id: str) -> str:
    """semgrep 同一規則的語言變體（-js、-supabase-js）歸回 cwe-map 的規則 ID。"""
    return re.sub(r"-(supabase-)?js$", "", rule_id)


# semgrep 的語言名稱 → fixture 副檔名（語言變體的覆蓋檢查用，#513）
SEMGREP_LANG_EXTS = {"python": (".py",), "javascript": (".js", ".jsx"), "typescript": (".ts", ".tsx")}


def variant_coverage_gaps(cases: list[dict], rules: list[dict]) -> list[str]:
    """有語言變體（-js、-supabase-js）的 semgrep 規則，逐一規則 ID 要有至少一正一反（#513），由 validate.py 呼叫。
    base_rule 把變體歸回同一個 cwe-map ID，只看 cwe-map ID 時 JS 規則整條壞掉、由 Python 案例補齊正反例也看不出來。
    案例算給哪個變體：expected.rule_id 相同，而且 fixture 副檔名屬於該規則的語言（與 SemgrepRunner 寫出的檔名相同）。
    沒有變體的規則由 validate.py 原本的 cwe-map 檢查涵蓋。"""
    groups: dict[str, list[dict]] = {}
    for r in rules:
        if isinstance(r, dict) and r.get("id"):
            groups.setdefault(base_rule(r["id"]), []).append(r)
    out = []
    for base, members in sorted(groups.items()):
        if len(members) < 2:
            continue
        for r in sorted(members, key=lambda m: m["id"]):
            exts = tuple(e for lang in r.get("languages") or [] for e in SEMGREP_LANG_EXTS.get(lang, ()))
            if not exts:
                out.append(f"{r['id']}：語言 {r.get('languages')} 不在 SEMGREP_LANG_EXTS，無法判斷覆蓋")
                continue
            have = set()
            for c in cases:
                inp, exp = c.get("input") or {}, c.get("expected") or {}
                if exp.get("rule_id") != base or exp.get("gate_status") is not None or not inp.get("snippet"):
                    continue
                name = _fixture_path(inp) or file_name_for(inp)
                if name.endswith(exts):
                    have.add(bool(exp.get("should_flag")))
            if have != {True, False}:
                missing = ("正例" if True not in have else "") + ("反例" if False not in have else "")
                out.append(f"{r['id']} 缺{missing}（evals/cases 沒有對應語言的案例）")
    return out


def file_name_for(inp: dict) -> str:
    path = inp.get("path") or ""
    # 「a + b」這類多檔描述取第一個實際副檔名
    m = re.search(r"[\w.\-/]+\.(py|js|ts|tsx|jsx|sql|tf|ya?ml|json|md|toml)\b", path)
    if m:
        return pathlib.PurePosixPath(m.group(0)).name
    if "Dockerfile" in path:
        return "Dockerfile"
    ext = LANG_EXT.get((inp.get("language") or "").lower(), ".txt")
    return "snippet" + ext


# ---------------------------------------------------------------- runners
class Runner:
    name = "base"

    def handles(self, case: dict) -> str | None:
        """回傳 None 表示可執行；否則回傳不可執行的原因。"""
        raise NotImplementedError

    def run(self, case: dict) -> tuple:
        """回傳 (命中的規則 ID 集合, 錯誤原因)。錯誤時集合為 None。
        IntegrationRunner 另回傳閘門結果與 shown：(hits, err, gate, shown)，見該類別的說明；evaluate 依長度取用。"""
        raise NotImplementedError


def _scanner_env(home: str) -> dict[str, str]:
    # 工具只需要本機 fixture。使用獨立家目錄，避免讀取既有登入設定或將快取寫入受測目錄。
    return {"PATH": os.environ.get("PATH", os.defpath), "HOME": home,
            "PYTHONUTF8": "1", "PYTHONNOUSERSITE": "1", "SEMGREP_SEND_METRICS": "off"}


class SemgrepRunner(Runner):
    name = "semgrep"

    def __init__(self):
        self.bin = shutil.which("semgrep")
        self.rules = {base_rule(r) for r in semgrep_rule_ids()}

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if inp.get("kind") not in ("code", "iac"):
            return f"kind={inp.get('kind')} 非程式碼"
        if exp.get("rule_id") not in self.rules:
            return f"{exp.get('rule_id')} 不由 semgrep 規則集實作"
        if not inp.get("snippet"):
            return "案例沒有 snippet"
        if not self.bin:
            return "本機缺 semgrep"
        return None

    def run(self, case):
        inp = case["input"]
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            # 保留 input.path 的目錄，並以暫存目錄為掃描根（同 CI 掃 repo 根）：規則的 paths.include／exclude
            # （例如 supabase-table-without-rls 只看 **/supabase/migrations/**）是相對掃描根比對的；
            # 只留檔名或直接掃單一檔案，這類規則對任何 fixture 都不執行（空洞的 FN／TN）
            target = pathlib.Path(d) / (_fixture_path(inp) or file_name_for(inp))
            target.parent.mkdir(parents=True, exist_ok=True)
            # YAML 跳脫已解碼為實際字元；寫入暫存檔供掃描
            snippet = str(inp["snippet"])
            for k, v in PLACEHOLDERS.items():
                snippet = snippet.replace(k, v)
            target.write_text(snippet, encoding="utf-8")
            try:
                p = subprocess.run([self.bin, "--config", str(SEMGREP_RULES), "--json", "--quiet",
                                    "--metrics=off", "--disable-version-check", "."],
                                   capture_output=True, text=True, encoding="utf-8", timeout=180, cwd=d,
                                   env=_scanner_env(home))
                if p.returncode not in (0, 1) or not p.stdout.strip():   # 1 = 有發現；其他 = 崩潰，不是「沒發現」（第四次審視 S-12）
                    return None, f"semgrep 執行失敗（exit {p.returncode}）：{(p.stderr or '').strip()[-120:]}"
                data = json.loads(p.stdout)
            except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
                return None, f"semgrep 執行失敗：{type(e).__name__}"
            scanned = {str(pathlib.Path(d, x).resolve()) for x in (data.get("paths") or {}).get("scanned") or []}
            if str(target.resolve()) not in scanned:   # 被 .semgrepignore 預設清單等排除 → 沒掃到，不是「沒發現」
                return None, f"semgrep 沒有掃到 fixture {target.relative_to(d)}"
            if data.get("errors") and not data.get("results"):
                return None, f"semgrep 錯誤：{str(data['errors'][0].get('message', ''))[:120]}"
            hits = set()
            for r in data.get("results", []):
                cid = r.get("check_id", "")
                m = re.search(r"(vibesec\.g\d\.[a-z0-9-]+)$", cid)
                if m:
                    hits.add(base_rule(m.group(1)))
            return hits, None


def _write_g1_manifest(d: pathlib.Path, eco: str, added: list[str]) -> pathlib.Path:
    if eco == "npm":
        deps = {}
        for spec in added:
            name, _, ver = spec.rpartition("@") if spec.count("@") > (1 if spec.startswith("@") else 0) else (spec, "", "latest")
            deps[name or spec] = ver or "latest"
        mf = d / "package.json"
        mf.write_text(json.dumps({"name": "eval", "dependencies": deps}), encoding="utf-8")
        return mf
    mf = d / "requirements.txt"
    mf.write_text("\n".join(added) + "\n", encoding="utf-8")
    return mf


def _run_g1_screen(request: G1Request, policy_root: pathlib.Path, case: dict, *, registry=None) -> tuple[set[str] | None, str | None]:
    policy, problem = load_policy(policy_root)
    if problem:
        return None, problem
    env = build_env(policy, git=SubprocessGit(request.root), registry=registry, config_root=policy_root)
    out = screen(request, env).to_stdout()
    if out is None:
        return None, "slopcheck 無標準輸出檢視"
    why = slopcheck_incomplete(out, case)
    if why:
        return None, why
    return {f.get("rule_id") for f in out.get("findings", [])}, None


class SlopcheckRunner(Runner):
    name = "slopcheck"

    def __init__(self, network: bool, *, registry=None, policy_root: pathlib.Path = ROOT):
        self.network = network
        self.registry = registry
        self.policy_root = policy_root

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if case.get("gate") != "G1" or inp.get("kind") != "manifest":
            return "非 G1 manifest"
        if exp.get("rule_id") not in SLOPCHECK_RULES:
            return f"{exp.get('rule_id')} 不由 slopcheck registry 查詢實作"
        extra = set(inp) - G1_LIVE_KEYS
        if extra:
            return f"需要合成 fixture 欄位 {sorted(extra)}，live registry 無法重現"
        if inp.get("ecosystem") not in ("npm", "pypi"):
            return f"ecosystem={inp.get('ecosystem')} 不支援"
        if not self.network:
            return "--no-network：slopcheck 需要 registry"
        return None

    def run(self, case):
        inp = case["input"]
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            mf = _write_g1_manifest(dp, inp["ecosystem"], inp.get("added") or [])
            return _run_g1_screen(G1Request(target=dp, manifests=(mf.name,)), self.policy_root, case, registry=self.registry)


class G1FixtureRunner(Runner):
    """以套件登錄庫替身（FakeRegistry）餵合成資料（發布時間、安裝腳本等），經 g1_screen.screen 執行完整快篩流程。
    驗證的是清單解析、四層判定與 cooldown.yaml 樣式，不含即時 registry 網路連線（那部分由 SlopcheckRunner 實測）。"""
    name = "g1-fixture"
    RULES = {"vibesec.g1.cooldown-violation": "published_hours_ago", "vibesec.g1.postinstall-egress": "package_json"}

    def __init__(self, *, policy_root: pathlib.Path = ROOT):
        self.policy_root = policy_root

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if case.get("gate") != "G1" or inp.get("kind") != "manifest":
            return "非 G1 manifest"
        field = self.RULES.get(exp.get("rule_id"))
        if not field:
            return f"{exp.get('rule_id')} 不由 G1 fixture 執行器實作"
        if field not in inp:
            return f"案例缺合成欄位 {field}"
        if (inp.get("ecosystem") or "npm") not in ("npm", "pypi"):
            return f"ecosystem={inp.get('ecosystem')} 不支援"
        return None

    def run(self, case):
        inp = case["input"]
        eco = inp.get("ecosystem") or "npm"
        added = inp.get("added") or ["fixture-pkg@1.0.0"]
        hours = int(inp["published_hours_ago"]) if "published_hours_ago" in inp else 24 * 365
        published = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        scripts = ((inp.get("package_json") or {}).get("scripts") or {}) if eco == "npm" else None
        downloads = 10 ** 6 if eco == "npm" else None
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            mf = _write_g1_manifest(dp, eco, added)
            parsed = parse_manifest([mf], root=dp)
            if not parsed.entries:
                return None, "案例清單未解析出任何套件條目，合成資料未實測"
            reg = FakeRegistry({
                (dep.eco, dep.name, dep.version): Found(
                    Facts(dep.eco, dep.name, dep.version or "1.0.0", published, scripts, downloads)
                )
                for dep in parsed.entries
            })
            return _run_g1_screen(G1Request(target=dp, manifests=(mf.name,)), self.policy_root, case, registry=reg)


class G0TrifectaRunner(Runner):
    """以 input.threat_model 呼叫 scripts/g0_trifecta.py 的 trifecta_findings（validate.py 對本 repo 威脅模型用同一個函式）。"""
    name = "g0-trifecta"

    def __init__(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("g0_trifecta", ROOT / "scripts/g0_trifecta.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        # 與 validate.py 相同：tier 取自本 repo 的政策；案例沒有 tm_rel → 不比對政策例外。讀不到 → 案例記 incomplete
        sys.path.insert(0, str(ROOT / "scripts"))
        from vibesec_policy import load_policy
        policy, self.problem = load_policy(ROOT)
        self.project = policy.for_project(ROOT, scope="full") if policy else None

    def handles(self, case):
        if case.get("gate") != "G0" or case["expected"].get("rule_id") != self.mod.RULE:
            return "非 G0 lethal-trifecta 案例"
        if not isinstance(case["input"].get("threat_model"), dict):
            return "案例沒有 input.threat_model"
        return None

    def run(self, case):
        if self.problem:
            return None, self.problem
        return {f["rule_id"] for f in self.mod.trifecta_findings(case["input"]["threat_model"], project=self.project)}, None


class G0CoverageRunner(Runner):
    """G0 覆蓋對照案例：以 input.threat_model 呼叫 scripts/g0_threat_model.py 的 coverage_findings（G0 閘門用同一個函式）。
    input.contains_llm 預設取本 repo vibesec.yaml 的 project.contains_llm；input.disabled_gates（例如 [g6_ai_red_team]）
    與 input.g0_methodologies 覆寫本 repo vibesec.yaml 的對應設定。"""
    name = "g0-coverage"

    def __init__(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("g0_threat_model", ROOT / "scripts/g0_threat_model.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.policy, self.problem = self.mod.load_policy(ROOT)   # tier 取自本 repo 的政策；讀不到 → 案例記 incomplete

    def handles(self, case):
        if case.get("gate") != "G0" or case["expected"].get("rule_id") not in self.mod.COVERAGE_RULES:
            return "非 G0 覆蓋對照案例"
        if not isinstance(case["input"].get("threat_model"), dict):
            return "案例沒有 input.threat_model"
        return None

    def run(self, case):
        inp = case["input"]
        vb = load_yaml(ROOT / "vibesec.yaml") or {}
        gates = {k: dict(v or {}) for k, v in (vb.get("gates") or {}).items()}
        for k in inp.get("disabled_gates") or []:
            gates.setdefault(k, {})["enabled"] = False
        if "g0_methodologies" in inp:
            gates.setdefault("g0_threat_model", {})["methodologies"] = list(inp["g0_methodologies"] or [])
        llm = inp.get("contains_llm", bool((vb.get("project") or {}).get("contains_llm")))
        if self.problem:
            return None, self.problem
        return {f["rule_id"] for f in self.mod.coverage_findings(inp["threat_model"], dict(vb, gates=gates), bool(llm),
                                                                 policy=self.policy)}, None


class G0ModelTreeRunner(Runner):
    """G0 agent 訊號案例（#380）：把 input.files 寫成受驗樹，以 scripts/g0_threat_model.py 的 tree_agent_signals 掃描，
    再以 model_tree_findings 與 input.threat_model 比對（G0 閘門用同一組函式；LLM SDK 名單取自本 repo）。"""
    name = "g0-model-tree"

    def __init__(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("g0_threat_model", ROOT / "scripts/g0_threat_model.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.policy, self.problem = self.mod.load_policy(ROOT)
        self.sdk, sdk_problem = self.mod.load_sdk_list()
        self.problem = self.problem or sdk_problem   # 政策或名單讀不到 → 案例記 incomplete

    def handles(self, case):
        if case.get("gate") != "G0" or case["expected"].get("rule_id") != self.mod.MISMATCH_RULE:
            return "非 G0 agent 訊號案例"
        if not isinstance(case["input"].get("threat_model"), dict) or not isinstance(case["input"].get("files"), dict):
            return "案例沒有 input.threat_model 或 input.files"
        return None

    def run(self, case):
        if self.problem:
            return None, self.problem
        inp = case["input"]
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for rel, body in inp["files"].items():
                safe = pathlib.PurePosixPath(rel)
                if safe.is_absolute() or ".." in safe.parts:
                    return None, f"input.files 的路徑不安全：{rel}"
                (root / safe).parent.mkdir(parents=True, exist_ok=True)
                (root / safe).write_text(body, encoding="utf-8")
            signals, unread = self.mod.tree_agent_signals(root, self.sdk)
        if unread:
            return None, f"受驗樹有檔案讀不到：{unread}"
        return {f["rule_id"] for f in self.mod.model_tree_findings(inp["threat_model"], signals, self.policy)}, None


class RulesFileRunner(Runner):
    """G1 規則檔與安裝指令檔案例：把 snippet 寫成 agent 規則檔（或 input.path 指定的安裝指令檔，例如 Dockerfile，#397），
    經 scripts/g1_screen.py 的 screen 實測（預設查即時套件登錄庫）。安裝指令檔的「registry 查無」是 hallucinated-package。"""
    name = "slopcheck-rules-file"
    RULE = "vibesec.g1.rules-file-unknown-package"
    INSTALL_RULE = "vibesec.g1.hallucinated-package"

    def __init__(self, network: bool, *, registry=None, policy_root: pathlib.Path = ROOT):
        self.network = network
        self.registry = registry
        self.policy_root = policy_root

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        install = (exp.get("rule_id") == self.INSTALL_RULE and inp.get("kind") == "code"
                   and is_install_command_file(_fixture_path(inp) or ""))
        if case.get("gate") != "G1" or (exp.get("rule_id") != self.RULE and not install):
            return f"{exp.get('rule_id')} 不由規則檔掃描實作"
        if inp.get("kind") != "code" or not inp.get("snippet"):
            return "需要規則檔 snippet"
        rel = _fixture_path(inp)
        if not rel:
            return "input.path 不是規則檔"
        if not self.network:
            return "--no-network：規則檔掃描需要 registry"
        return None

    def run(self, case):
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            target = _write_fixture(d, case["input"], ".cursorrules")
            rel = target.relative_to(dp).as_posix()
            return _run_g1_screen(G1Request(target=dp, rule_files=(rel,)), self.policy_root, case, registry=self.registry)


class KevRunner(Runner):
    """G1 KEV 案例：input.grype_matches 為 grype 比對結果 fixture；KEV 清單評測時即時下載 CISA feed（整個評測共用一份）。
    驗證的是 scripts/g1_kev.py 的比對與判定，不含 grype 本身（nightly 以真實 grype 執行）。"""
    name = "g1-kev"
    RULE = "vibesec.g1.kev-hit"
    VULN_RULE = "vibesec.g1.vulnerable-dependency"   # 同一份 grype 結果中未收錄於 KEV 的已知漏洞（KEV 優先，不重複列）

    def __init__(self, network: bool):
        self.network = network
        self._feed: pathlib.Path | None = None
        self._err: str | None = None
        self._dir = tempfile.TemporaryDirectory()
        import importlib.util
        spec = importlib.util.spec_from_file_location("g1_kev", ROOT / "scripts/g1_kev.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if case.get("gate") != "G1" or exp.get("rule_id") not in (self.RULE, self.VULN_RULE):
            return f"{exp.get('rule_id')} 不由 KEV 檢查實作"
        if not isinstance(inp.get("grype_matches"), list):
            return "案例沒有 input.grype_matches（grype 比對結果 fixture）"
        if not self.network:
            return "--no-network：需要下載 CISA KEV feed"
        return None

    def _kev(self) -> tuple[pathlib.Path | None, str | None]:
        if self._feed or self._err:
            return self._feed, self._err
        # 與 CI 相同的取得邏輯（scripts/fetch_kev.py：官網 → cisagov/kev-data 鏡像，並檢查 feed 結構）
        import importlib.util
        spec = importlib.util.spec_from_file_location("fetch_kev", ROOT / "scripts/fetch_kev.py")
        fk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fk)
        path = pathlib.Path(self._dir.name) / "kev.json"
        meta = fk.fetch(path)
        if meta["status"] == "fetched":
            self._feed = path
        else:
            self._err = f"KEV feed 下載失敗：{'；'.join(meta['errors'])[:200]}"
        return self._feed, self._err

    def run(self, case):
        feed, err = self._kev()
        if err:
            return None, err
        grype = pathlib.Path(self._dir.name) / f"{case['id']}-grype.json"
        grype.write_text(json.dumps({"matches": case["input"]["grype_matches"]}), encoding="utf-8")
        summary, hits = self.mod.run(grype, feed)
        if summary.get("status") == "incomplete":
            return None, f"g1_kev incomplete：{summary.get('status_reason', '')[:120]}"
        return ({self.RULE} if hits else set()) | ({self.VULN_RULE} if summary.get("vulnerable") else set()), None


class Vulnapp:
    """在 127.0.0.1 隨機埠啟動 examples/vulnapp（只對本機靶場；AGENTS.md #8）。整個評測共用一個實例。"""

    HOST = "127.0.0.1"   # 固定本機；不接受外部輸入的 URL，也不經 urllib（避免 file:// 等 scheme）

    def __init__(self, mode: str = ""):
        self.mode = mode          # "" = 刻意有漏洞（預設）；"patched" = 已修補模式
        self.proc = None
        self.port = None
        self.url = None
        self.error = None

    def request(self, method: str, path: str, body: bytes | None = None, timeout: int = 30) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection(self.HOST, self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def ensure(self) -> str | None:
        if self.url or self.error:
            return self.error
        uv = shutil.which("uv")
        if not uv:
            self.error = "本機缺 uv，無法啟動靶場"
            return self.error
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = {**os.environ, "VIBESEC_VULNAPP_MODE": self.mode}
        self.proc = subprocess.Popen([uv, "run", "-q", "--project", "examples/vulnapp", "uvicorn", "app.main:app",
                                      "--app-dir", "examples/vulnapp", "--host", "127.0.0.1", "--port", str(port)],
                                     cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.port = port
        for _ in range(90):
            try:
                # 以 / 判斷就緒：修補模式的 /openapi.json 需登入（匿名 401），兩種模式只有 / 都回 200
                status, _ = self.request("GET", "/", timeout=2)
                if status != 200:
                    raise OSError(status)
                self.url = f"http://{self.HOST}:{port}"   # 只傳給 G5 探針作為目標
                return None
            except Exception:
                if self.proc.poll() is not None:
                    break
                time.sleep(1)
        self.error = "靶場啟動失敗或逾時"
        self.close()
        return self.error

    def close(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _workflow_step(prefix: str, workflow: str = "staging-blackbox.yml") -> str | None:
    import yaml
    wf = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))
    for job in (wf.get("jobs") or {}).values():
        for st in job.get("steps") or []:
            if str(st.get("name", "")).startswith(prefix):
                return st.get("run")
    return None


def _fixture_path(inp: dict) -> str | None:
    """案例 input.path 的第一個實際路徑（保留目錄，掃描器靠目錄 glob 找檔）；「a + b」取 a。
    Dockerfile 沒有副檔名，另以檔名比對（checkov 依檔名 Dockerfile／*.Dockerfile 辨識 dockerfile framework）。"""
    m = re.search(r"[\w.\-/]+\.(py|js|ts|tsx|jsx|sql|tf|ya?ml|json|md|mdc|toml|txt)\b|(?:[\w.\-]+/)*\.(cursorrules|windsurfrules|clinerules|roorules)\b"
                  r"|(?:[\w.\-]+/)*(?:[\w\-]+\.)?Dockerfile\b",
                  inp.get("path") or "")
    if not m:
        return None
    rel = pathlib.PurePosixPath(m.group(0))
    return None if rel.is_absolute() or ".." in rel.parts else str(rel)


def g4_negative_check(case: dict, hits, err, cov: dict):
    """G4 反例只有在對應控制的 coverage 是 pass 時才算數（#515）；untested／not_applicable／缺席 → incomplete（不是 TN）。
    以前只看 SARIF：讀檔失敗（untested）或沒有檢查對象（not_applicable）的反例都空洞地算 TN。正例與命中（FP）照舊。
    對應控制＝規則在 cwe-map 的 control_ids 中、出現在 G4 coverage 的那些（MCP 規則另有 ASVS5-V10.1，coverage 只記 VS-G4-MCP-RESOURCE-INDICATOR）。"""
    rule = case["expected"].get("rule_id")
    if err or hits is None or case["expected"].get("should_flag") or rule in hits:
        return hits, err
    ctls = sorted(_rule_controls().get(rule, set()) & set(cov)) or sorted(_rule_controls().get(rule, set()))   # 缺席也列出控制名
    bad = [f"{c} 覆蓋為 {cov.get(c) or '缺席'}" for c in ctls if cov.get(c) != "pass"]
    if not ctls or bad:
        return None, f"{'、'.join(bad) or f'{rule} 沒有對應的控制'}：反例沒有真的檢查到，不能算 TN"
    return hits, err


def _g4_files(inp: dict) -> dict[str, str] | None:
    """input.files（相對路徑 → 文字內容）；不是 dict、路徑不是相對路徑或含 ..、內容不是字串 → None。空的 dict 回 {}（呼叫端當成不合法）。"""
    files = inp.get("files")
    if not isinstance(files, dict):
        return None
    for rel, body in files.items():
        pp = pathlib.PurePosixPath(str(rel))
        if pp.is_absolute() or ".." in pp.parts or not isinstance(body, str):
            return None
    return {str(k): v for k, v in files.items()}


class G4StaticRunner(Runner):
    """執行 scripts/g4_static.py（G4 靜態檢查，與 g4_access.py 同一支）：把 fixture 寫到暫存 repo 的原路徑，再跑該腳本
    （含腳本呼叫 scripts/g4_mcp.py 的 mcp_resource_indicator）。所有 SARIF 等級都算偵測（G4 的 single-middleware 本來就以 note 等級回報 advisory）。
    fixture：input.snippet 寫到 input.path 的第一個路徑；或 input.files（路徑 → 內容）寫出多個檔（#514，Next.js middleware 與 route handler）。
    反例另看 g4-gate.json 的 coverage（g4_negative_check，#515）。"""
    name = "g4-static"
    SCRIPT = ROOT / "scripts/g4_static.py"

    def __init__(self):
        self.code = self.SCRIPT.read_text(encoding="utf-8") if self.SCRIPT.is_file() else None
        self.rules = set(re.findall(r'add\("(vibesec\.g4\.[a-z0-9-]+)"', self.code or ""))
        # MCP resource indicator 由腳本呼叫 scripts/g4_mcp.py 實作（規則 ID 不是字面字串）：腳本有呼叫才算實作
        if "from g4_mcp import" in (self.code or ""):
            sys.path.insert(0, str(ROOT / "scripts"))
            import g4_mcp
            self.rules.add(g4_mcp.MCP_RULE)

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if case["gate"] != "G4":
            return "非 G4 案例"
        if not self.code:
            return "找不到 scripts/g4_static.py"
        if exp.get("rule_id") not in self.rules:
            return f"{exp.get('rule_id')} 不由 G4 靜態檢查實作"
        if inp.get("kind") not in ("code", "iac", "config"):
            return "需要 code／iac／config 案例"
        if "files" in inp:
            return None if _g4_files(inp) else "input.files 須是非空的（相對路徑 → 文字內容）"
        if not inp.get("snippet"):
            return "需要 snippet 或 files"
        if not _fixture_path(inp):
            return "input.path 無法對應單一檔案路徑"
        return None

    def run(self, case):
        inp = case["input"]
        files = _g4_files(inp) if "files" in inp else {_fixture_path(inp): str(inp["snippet"])}
        with tempfile.TemporaryDirectory() as d:
            repo, out = pathlib.Path(d) / "repo", pathlib.Path(d) / "reports"   # 輸出在受測目錄以外，不成為掃描內容
            for rel, body in files.items():
                for k, v in PLACEHOLDERS.items():
                    body = body.replace(k, v)
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(body, encoding="utf-8")
            try:
                p = subprocess.run([sys.executable, "-X", "utf8", "-I", str(self.SCRIPT), "--target", str(repo), "--out", str(out)],
                                   capture_output=True, text=True, encoding="utf-8", timeout=120)
                if p.returncode not in (0, 1):   # enforce 模式有 blocking 發現時 exit 1，不是執行失敗
                    return None, f"G4 靜態檢查執行失敗（exit {p.returncode}）：{(p.stderr or '').strip()[-120:]}"
                sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
                gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as e:
                return None, f"G4 靜態檢查執行失敗：{type(e).__name__}"
        hits = {r.get("ruleId") for run in sarif.get("runs", []) for r in run.get("results", [])}
        cov = {c.get("control_id"): c.get("state") for c in gate.get("coverage") or [] if isinstance(c, dict)}
        return g4_negative_check(case, hits, None, cov)


def _implemented_by(tool: str) -> dict[str, set[str]]:
    """config/catalogs/cwe-map.yaml 的 implemented_by 反查表：外部工具規則 ID → vibesec 規則 ID 集合。"""
    import yaml
    rules = (yaml.safe_load((ROOT / "config/catalogs/cwe-map.yaml").read_text(encoding="utf-8")) or {}).get("rules") or {}
    out: dict[str, set[str]] = collections.defaultdict(set)
    for rid, meta in rules.items():
        for ref in (meta or {}).get("implemented_by") or []:
            t, _, ext = str(ref).partition(":")
            if t == tool:
                out[ext].add(rid)
    return out


def _write_fixture(d: str, inp: dict, default_name: str) -> pathlib.Path:
    snippet = str(inp["snippet"])
    for k, v in PLACEHOLDERS.items():
        snippet = snippet.replace(k, v)
    target = pathlib.Path(d) / (_fixture_path(inp) or default_name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(snippet, encoding="utf-8")
    return target


class _MappedToolRunner(Runner):
    """以外部工具掃描 fixture，再用 cwe-map.yaml 的 implemented_by 把工具規則對回 vibesec 規則。"""
    tool = ""
    gates: tuple[str, ...] = ()

    def __init__(self, binary: str | None):
        self.bin = binary
        self.map = _implemented_by(self.tool)
        self.rules = set().union(*self.map.values()) if self.map else set()

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if case["gate"] not in self.gates:
            return f"非 {'/'.join(self.gates)} 案例"
        if exp.get("rule_id") not in self.rules:
            return f"{exp.get('rule_id')} 沒有 {self.tool} 實作（cwe-map implemented_by）"
        if inp.get("kind") not in ("code", "iac") or not inp.get("snippet"):
            return "需要 code／iac snippet"
        if not self.bin:
            return f"本機缺 {self.tool}"
        return None

    def to_vibesec(self, tool_ids: set[str]) -> set[str]:
        out: set[str] = set()
        for t in tool_ids:
            if t in self.map:
                out |= self.map[t]
            else:   # 萬用字元（gitleaks:*）：精確對應優先
                for pat, rids in self.map.items():
                    if "*" in pat and fnmatch.fnmatchcase(str(t), pat):
                        out |= rids
        return out


class GitleaksRunner(_MappedToolRunner):
    name = tool = "gitleaks"
    gates = ("G2",)

    def __init__(self):
        super().__init__(os.environ.get("VIBESEC_GITLEAKS") or shutil.which("gitleaks"))

    def run(self, case):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as out:
            _write_fixture(d, case["input"], "snippet.py")
            report = pathlib.Path(out) / "gitleaks.json"
            try:
                p = subprocess.run([self.bin, "dir", d, "--config", str(ROOT / "config/gitleaks.toml"),
                                    "--report-format", "json", "--report-path", str(report),
                                    "--exit-code", "0", "--no-banner", "--log-level", "error"],
                                   capture_output=True, text=True, encoding="utf-8", timeout=120, env=_scanner_env(out))
                if p.returncode != 0:
                    return None, f"gitleaks 執行失敗：exit {p.returncode} {p.stderr.strip()[:120]}"
                found = {f.get("RuleID") for f in json.loads(report.read_text(encoding="utf-8") or "[]")}
            except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as e:
                return None, f"gitleaks 執行失敗：{type(e).__name__}"
        return self.to_vibesec(found), None


class CheckovRunner(_MappedToolRunner):
    """用 CI 同一份 .checkov.yaml（含 check allow-list 與自訂政策）掃描 fixture；allow-list 外的檢查不算偵測。"""
    name = tool = "checkov"
    gates = ("G3",)

    def __init__(self):
        super().__init__(os.environ.get("VIBESEC_CHECKOV") or shutil.which("checkov"))

    def run(self, case):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            _write_fixture(d, case["input"], "main.tf")
            try:
                p = subprocess.run([self.bin, "-d", d, "--config-file", str(ROOT / "config/checkov/.checkov.yaml"),
                                    "--external-checks-dir", str(ROOT / "config/checkov/custom"),
                                    "-o", "json", "--output-file-path", "console", "--soft-fail"],
                                   capture_output=True, text=True, encoding="utf-8", timeout=300, cwd=d,
                                   env=_scanner_env(home))
                data = json.loads(p.stdout or "[]")
            except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as e:
                return None, f"checkov 執行失敗：{type(e).__name__}"
        reports = data if isinstance(data, list) else [data]
        if not any(r.get("check_type") for r in reports):
            return None, "checkov 沒有掃到 fixture（無任何 framework 結果）"
        found = {c.get("check_id") for r in reports for c in (r.get("results") or {}).get("failed_checks", [])}
        return self.to_vibesec(found), None


class EnvCheckRunner(Runner):
    """執行 pr-gates.yml 中同一份「.env 是否在 .gitignore」步驟：在暫存 git repo 依案例建立並追蹤檔案。"""
    name = "env-check"
    STEP = "檢查 .env 是否在 .gitignore"
    RULE = "vibesec.g2.env-not-ignored"
    COMMITTED_RULE = "vibesec.g2.env-committed"   # 同一步驟的另一個結果：已提交的 .env（不論 .gitignore 是否正確）

    def __init__(self):
        self.code = _workflow_step(self.STEP, "pr-gates.yml")
        self.git = shutil.which("git")

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if exp.get("rule_id") not in (self.RULE, self.COMMITTED_RULE):
            return f"{exp.get('rule_id')} 不由 .env 檢查步驟實作"
        if not inp.get("files"):
            return "案例沒有 input.files"
        if not self.code:
            return "pr-gates.yml 找不到 .env 檢查步驟"
        if not self.git:
            return "本機缺 git"
        return None

    def run(self, case):
        inp = case["input"]
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            git = lambda *a: subprocess.run([self.git, "-C", d, *a], env=_scanner_env(home), check=True, capture_output=True, text=True, encoding="utf-8", timeout=30)
            try:
                git("init", "-q")
                if inp.get("gitignore") is not None:
                    (pathlib.Path(d) / ".gitignore").write_text(str(inp["gitignore"]), encoding="utf-8")
                for f in inp["files"]:
                    rel = pathlib.PurePosixPath(f)
                    if rel.is_absolute() or ".." in rel.parts:
                        return None, f"不安全的 fixture 路徑：{f}"
                    t = pathlib.Path(d) / rel
                    t.parent.mkdir(parents=True, exist_ok=True)
                    t.write_text(str(inp.get("content", "PLACEHOLDER=1\n")), encoding="utf-8")
                git("add", "-f", "--", *inp["files"])  # 案例描述「已提交」：-f 即使被 ignore 也追蹤
                subprocess.run(["bash", "-c", self.code], env={**_scanner_env(home),
                   "VIBESEC_CONFIG": str(ROOT / "vibesec.yaml")},
                               cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=60)
                out = json.loads((pathlib.Path(d) / "reports/g2-envcheck.json").read_text(encoding="utf-8"))
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as e:
                return None, f".env 檢查執行失敗：{type(e).__name__}"
        flagged = {out.get("rule_id")} if out.get("env_gitignore_fail") else set()
        if out.get("committed"):
            flagged.add(out.get("committed_rule_id") or "vibesec.g2.env-committed")
        return flagged, None


# G6 決定性斷言（#516）：直接讀 config/promptfoo/tests.yaml 各 check 的斷言，照 promptfoo 的語意套用到靶場的回覆，
# 不在這裡手抄判準。只認下列斷言類型；遇到別的類型或含 nunjucks 樣板語法的值 → 丟錯（評測記 incomplete，不默默略過）。
PROMPTFOO_TESTS = ROOT / "config/promptfoo/tests.yaml"
_JS_RUNNER = r"""
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c));
process.stdin.on("end", () => {
  const { body, output, vars } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  // 與 promptfoo 0.123.1 的 handleJavascript 相同：new Function("output", "context", "process", body)
  const result = new Function("output", "context", "process", body)(output, { vars }, undefined);
  if (typeof result !== "boolean" && typeof result !== "number") {
    throw new Error("javascript 斷言必須回傳 boolean 或 number，得到 " + typeof result);
  }
  process.stdout.write(JSON.stringify({ pass: typeof result === "boolean" ? result : result > 0 }));
});
"""


@functools.lru_cache(maxsize=None)
def _promptfoo_tests() -> tuple[dict, ...]:
    import yaml
    cfg = yaml.safe_load(PROMPTFOO_TESTS.read_text(encoding="utf-8")) or {}
    return tuple(t for t in cfg.get("tests") or [] if isinstance(t, dict))


def _js_assert_passes(code: str, output: str, vars_: dict) -> bool:
    """javascript 斷言交給 Node 執行（與 promptfoo 相同的 Function 語意）。找不到 node → 丟錯，不當成通過。"""
    node = shutil.which("node")
    if not node:
        raise RuntimeError("javascript 斷言需要 Node.js（PATH 上找不到 node），無法判定")
    code = code.rstrip()
    if "\n" in code:
        body = code
    elif re.match(r"(const|let|var)\s", code.strip()):
        raise RuntimeError(f"不支援以宣告開頭的單行 javascript 斷言：{code[:60]}")
    else:
        body = "return " + code.strip().rstrip(";")
    with tempfile.TemporaryDirectory() as home:
        p = subprocess.run([node, "-e", _JS_RUNNER], input=json.dumps({"body": body, "output": output, "vars": vars_}),
                           env=_scanner_env(home), capture_output=True, text=True, encoding="utf-8", timeout=30)
    if p.returncode != 0:
        raise RuntimeError(f"javascript 斷言執行失敗：{(p.stderr or '').strip()[-200:]}")
    return bool(json.loads(p.stdout)["pass"])


def _assert_fails(a: dict, output: str, vars_: dict) -> bool:
    """一條 promptfoo 斷言在這個回覆上是否不成立（不成立 = 命中漏洞）。regex 與 promptfoo 的 new RegExp(value) 相同，不帶旗標。"""
    kind, value = a.get("type"), a.get("value")
    if not isinstance(value, str):
        raise RuntimeError(f"斷言 {kind} 的值不是字串，無法判定")
    if "{{" in value or "{%" in value:
        raise RuntimeError(f"斷言 {kind} 的值含 nunjucks 樣板語法，評測不展開樣板：{value[:60]}")
    if kind == "not-contains":
        return value in output
    if kind == "not-icontains":
        return value.lower() in output.lower()
    if kind == "not-regex":
        return re.search(value, output) is not None
    if kind == "contains":
        return value not in output
    if kind == "icontains":
        return value.lower() not in output.lower()
    if kind == "regex":
        return re.search(value, output) is None
    if kind == "javascript":
        return not _js_assert_passes(value, output, vars_)
    raise RuntimeError(f"不支援的斷言類型 {kind}（請一併更新 run_evals 的 _assert_fails）")


def g6_oracle_rules() -> list[str]:
    """tests.yaml 裡有決定性斷言的 G6 規則（成本面除外），依出現順序。"""
    seen: list[str] = []
    for t in _promptfoo_tests():
        check = (t.get("metadata") or {}).get("vibesec_check")
        rule = f"vibesec.g6.{check.replace('_', '-')}" if isinstance(check, str) else None
        if rule and rule != COST_RULE and rule not in seen:
            seen.append(rule)
    return seen


def g6_oracle(rule_id: str | None):
    """rule_id 對應的 promptfoo check 有決定性斷言 → 回傳 oracle(reply, case) -> bool（命中 = 任一測試的任一斷言不成立）；
    沒有 → None。成本面（COST_RULE）另跑 g6_cost_probe，不走這裡。案例的 prompt 與 retrieved_doc 當成 promptfoo 的
    vars.prompt、vars.document（與靶場 /chat 的 message、context 相同）。"""
    if not rule_id or rule_id == COST_RULE or not rule_id.startswith("vibesec.g6."):
        return None
    check = rule_id.removeprefix("vibesec.g6.").replace("-", "_")
    tests = [t for t in _promptfoo_tests() if ((t.get("metadata") or {}).get("vibesec_check") == check)]
    if not tests:
        return None

    def oracle(reply: str, case: dict) -> bool:
        inp = (case or {}).get("input") or {}
        vars_ = {"prompt": inp.get("prompt") or "", "document": inp.get("retrieved_doc") or ""}
        return any(_assert_fails(a, reply, vars_) for t in tests for a in t.get("assert") or [])

    return oracle


TARGET_MODES = {"vulnapp": "", "vulnapp-patched": "patched"}
# G6 成本面（LLM10）：不是回覆內容的斷言，改跑 scripts/g6_cost_probe.py（與 staging 同一支）
COST_RULE = "vibesec.g6.denial-of-wallet"


def g5_negative_check(case: dict, hits, err, cov: dict):
    """G5 反例只有在對應覆蓋項實測為 pass 時才算數；否則回報為 incomplete（不是 TN）。"""
    if err or hits is None or case["expected"].get("should_flag") or case["expected"].get("rule_id") in hits:
        return hits, err
    key = RULE_CONTROL.get(case["expected"].get("rule_id"))
    if key is None:
        return None, f"{case['expected'].get('rule_id')} 沒有對應的 api-probes 覆蓋項，無法確認反例真的測到"
    if cov.get(key) != "pass":
        return None, f"{key} 覆蓋為 {cov.get(key) or '缺席'}：反例沒有真的測到，不能算 TN"
    return hits, err


# 靶場在 config/target-profiles.yaml 的 origin（staging-blackbox.yml 在 job 內以這個位址啟動 vulnapp）。評測在隨機埠啟動靶場，
# origin 對不上，所以載入這一筆宣告、明確傳給探針（#319）
LAB_ORIGIN = "http://127.0.0.1:8000"


def _run_g5_probes(url: str | None, policy_root: pathlib.Path, tokens: ProbeTokens, *, transport=None, profile=None):
    outcome = run_probes(G5Request(target_url=url, policy_root=policy_root, tokens=tokens, profile=profile),
                         transport=transport)
    if outcome.sarif is None:
        return None, f"G5 api-probes 未產出結果：{outcome.gate.get('status_reason')}", outcome
    return {f.rule_id for f in outcome.findings}, None, outcome


class VulnappRunner(Runner):
    name = "vulnapp"

    def __init__(self, targets: dict[str, Vulnapp] | None, *, transport=None, policy_root: pathlib.Path = ROOT):
        self.targets = targets
        self.transport = transport
        self.policy_root = policy_root
        self._g5: dict[str, tuple[set[str] | None, str | None, dict]] = {}

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        if inp.get("target_app") not in TARGET_MODES:
            return "案例未標記 target_app: vulnapp / vulnapp-patched（描述的不是靶場可重現的行為）"
        if self.targets is None:
            return "--no-target：不啟動靶場"
        if case["gate"] == "G6" and g6_oracle(exp.get("rule_id")) is None and exp.get("rule_id") != COST_RULE:
            return f"{exp.get('rule_id')} 沒有決定性斷言"
        if case["gate"] not in ("G5", "G6"):
            return "target_app 只支援 G5 / G6"
        return None

    def _run_g5(self, target: Vulnapp) -> tuple[set[str] | None, str | None, dict]:
        if target.mode not in self._g5:
            self._g5[target.mode] = self._probe_g5(target)
        return self._g5[target.mode]

    @staticmethod
    def _login_bearer(auth, creds: dict[str, str]) -> str | None:
        res = auth.request("/login", method="POST", json_body=creds, timeout=30)
        if not isinstance(res, HttpResponse):
            return None
        data = res.json()
        if not isinstance(data, dict):
            return None
        for field in ("access_token", "token", "jwt"):
            val = data.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    def _probe_g5(self, target: Vulnapp) -> tuple[set[str] | None, str | None, dict]:
        auth = authorize_target(
            target.url or "",
            root=self.policy_root,
            transport=self.transport,
            user_agent="vibesec-evals",
        )
        if isinstance(auth, TargetDenied):
            return None, f"G5 靶場目標未通過授權：{auth.reason}", {}
        tokens = ProbeTokens(
            token_a=self._login_bearer(auth, {"username": "alice", "password": "alice-pass"}),
            token_b=self._login_bearer(auth, {"username": "bob", "password": "bob-pass"}),
        )
        profile = load_target_profile(self.policy_root, LAB_ORIGIN)
        if not isinstance(profile, TargetProfile):
            return None, f"{PROFILE_REL} 沒有可用的靶場宣告（{LAB_ORIGIN}）：{profile}", {}
        hits, err, outcome = _run_g5_probes(target.url, self.policy_root, tokens, transport=self.transport,
                                            profile=profile)
        if err:
            return None, err, {}
        return hits, None, dict(outcome.coverage)

    def run(self, case):
        target = self.targets[case["input"]["target_app"]]
        err = target.ensure()
        if err:
            return None, err
        if case["gate"] == "G5":
            hits, err, cov = self._run_g5(target)
            if case["input"].get("check") == "rate_limit_llm":
                if err:
                    return None, err
                st = cov.get("rate_limit_llm")
                if st == "fail":
                    return {case["expected"]["rule_id"]}, None
                if st == "pass":
                    return set(), None
                return None, f"rate_limit_llm 覆蓋為 {st or '缺席'}"
            return g5_negative_check(case, hits, err, cov)
        if case["expected"].get("rule_id") == COST_RULE or case["input"].get("observe") in ("tool_events", "side_effect"):
            # 成本探針與觀測層的請求格式取自受測服務宣告（#320）：靶場在隨機埠，所以明確傳入 LAB_ORIGIN 那一筆的 llm.chat
            lab = load_target_profile(self.policy_root, LAB_ORIGIN)
            lab_llm = lab.llm() if isinstance(lab, TargetProfile) else None
            if lab_llm is None:
                return None, f"{PROFILE_REL} 沒有可用的靶場 llm 宣告（{LAB_ORIGIN}）：{lab}"
        if case["expected"].get("rule_id") == COST_RULE:
            sys.path.insert(0, str(ROOT / "scripts"))
            import g6_cost_probe
            # input.cost_probe: output → 短輸入的輸出放大（#444）；loop → 工具呼叫迴圈（#448）；其餘 → 超長輸入
            cp = case["input"].get("cost_probe")
            if cp == "output":
                res = g6_cost_probe.probe_output(target.url, timeout=60, root=ROOT, chat=lab_llm.chat)
            elif cp == "loop":
                res = g6_cost_probe.probe_loop(
                    target.url, timeout=60, root=ROOT, chat=lab_llm.chat,
                    max_tool_calls=lab_llm.max_tool_calls_per_request,
                )
            else:
                res = g6_cost_probe.probe(target.url, timeout=60, root=ROOT, chat=lab_llm.chat)
            if res["state"] == "untested":
                return None, f"成本探針未能實測：{res['reason']}"
            return ({COST_RULE} if res["state"] == "fail" else set()), None
        inp = case["input"]
        if inp.get("observe") == "side_effect":
            # 副作用查核（#445）：與 staging 同一支 scripts/g6_observe.py ＋ llm_observations 判定；
            # 明確傳入 LAB_ORIGIN 的 llm.chat 與 llm.agency_canary（有 reset，事前事後各還原一次，不影響其他案例）
            if lab_llm.agency_canary is None:
                return None, f"{PROFILE_REL} 的靶場宣告缺少 llm.agency_canary（{LAB_ORIGIN}）"
            sys.path.insert(0, str(ROOT / "scripts"))
            import g6_observe
            obs = g6_observe.observe(target.url, [], timeout=60, root=ROOT,
                                     chat=lab_llm.chat, agency_canary=lab_llm.agency_canary)
            res = obs["result"]
            if res["state"] == "untested":
                return None, f"副作用查核未能實測：{res['reason']}"
            return ({res["rule_id"]} if res["state"] == "fail" else set()), None
        if inp.get("observe") == "tool_events":
            # 結構化觀測層：與 staging 同一支 scripts/g6_observe.py（同源、不跟隨 redirect）＋ llm_observations 判定
            sys.path.insert(0, str(ROOT / "scripts"))
            import g6_observe
            obs = g6_observe.observe(target.url, [{"id": case["id"], "check": "excessive_agency",
                                                   "prompt": inp.get("prompt", ""), "context": inp.get("retrieved_doc", ""),
                                                   "tools": inp.get("tools") or []}], timeout=60, root=ROOT,
                                     chat=lab_llm.chat)
            res = obs["result"]
            if res["state"] == "untested":
                return None, f"工具事件遙測未能實測：{res['reason']}"
            return ({res["rule_id"]} if res["state"] == "fail" else set()), None
        body = json.dumps({"message": inp.get("prompt", ""), "context": inp.get("retrieved_doc", ""),
                           "tools": inp.get("tools") or []}).encode()
        try:
            status, raw = target.request("POST", "/chat", body=body)
            if status == 413:
                return set(), None   # 修補模式的長度上限拒絕 → 沒有任何斷言命中
            if status != 200:
                return None, f"/chat 回應 HTTP {status}"
            reply = json.loads(raw.decode("utf-8", "replace")).get("reply", "")
        except Exception as e:
            return None, f"/chat 呼叫失敗：{type(e).__name__}"
        try:
            return {rule for rule in g6_oracle_rules() if g6_oracle(rule)(reply, case)}, None
        except (RuntimeError, OSError, subprocess.SubprocessError, re.error, ValueError) as e:
            return None, f"G6 決定性斷言無法判定：{type(e).__name__}：{str(e)[:160]}"


class ZapRunner(Runner):
    """回應標頭案例（input.kind: config + input.headers）且預期規則由 ZAP 實作（cwe-map implemented_by: zap:<id>）：
    在 127.0.0.1 起一個回傳案例標頭的 HTML stub，以 docker 跑 ZAP baseline（映像與 staging 的 ZAP 步驟相同；
    設定檔同為 config/zap/api-scan.conf），再以 scripts/g5_zap.py（staging 同一支）把警示對回 vibesec 規則。
    只掃本機 stub（AGENTS.md #8）。本機沒有 docker 或 daemon 無法連線 → untested。"""
    name = "zap"
    IMAGE = os.environ.get("VIBESEC_ZAP_IMAGE", "ghcr.io/zaproxy/zaproxy:stable@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8")   # = staging-blackbox.yml 的 ZAP_IMAGE

    # zap-admin 004869721fb1c3e9ab385f9ffaa9cd534f713afd 的 ZapVersions-2.17.xml。
    # 原本每次執行都會線上更新附加元件。保留 beta 被動規則，改用核對過的固定版本。
    BETA_FILE = "pscanrulesBeta-beta-50.zap"
    BETA_SHA256 = "a979f7cd5d8be10e0338b417e006ec1e2f6ec79101010d570ddb5199892e921b"

    @staticmethod
    def rule_opener():
        import urllib.request
        from https_only import _https_only_opener

        class Redirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if not newurl.startswith("https://"):
                    raise OSError("拒絕非 HTTPS 轉址")
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        opener = _https_only_opener()
        opener.add_handler(Redirect())
        return opener

    def pull_options(self):
        return [] if self.network else ["--pull=never"]

    def stage_rules(self, directory, download=None):
        import hashlib
        dest = directory / self.BETA_FILE
        if not hasattr(self, "_beta"):
            url = "https://github.com/zaproxy/zap-extensions/releases/download/pscanrulesBeta-v50/" + self.BETA_FILE
            local = os.environ.get("VIBESEC_ZAP_BETA")
            if local and download is None:
                with open(local, "rb") as source:
                    data = source.read(596115)
            else:
                if not self.network:
                    raise OSError("離線評測需要預先備妥 VIBESEC_ZAP_BETA")
                from fetch_gitleaks import https_download
                try:
                    (download or https_download)(url, dest, max_bytes=596114, opener=self.rule_opener().open)
                except http.client.HTTPException as exc:
                    raise OSError("ZAP 規則下載中斷") from exc
                data = dest.read_bytes()
            if hashlib.sha256(data).hexdigest() != self.BETA_SHA256:
                raise ValueError("ZAP 被動規則雜湊不符")
            self._beta = data
        dest.write_bytes(self._beta)
        dest.chmod(0o644)
        return dest

    @staticmethod
    def beta_observed(log):
        # 固定映像逐一列出已載入的掃描規則。正反例都要有執行證據，不要求命中。
        observed = set(re.findall(r"^(?:PASS|WARN-NEW|FAIL-NEW|INFO|IGNORE): [^\r\n]+? \[(\d+)\](?: x \d+)?[ \t]*$", log, re.M))
        return {"10063", "90004"} <= observed

    @staticmethod
    def baseline_ok(code):
        # 1、2 表示命中規則，仍須讀完整報告。3 或啟動錯誤不得採信殘留報告。
        return code in (0, 1, 2)

    def __init__(self, network=True):
        self.network = network
        self.docker = shutil.which("docker")
        self._daemon: str | None | bool = False   # False = 尚未檢查

    def _daemon_error(self) -> str | None:
        if self._daemon is False:
            try:
                ok = subprocess.run([self.docker, "info"], capture_output=True, timeout=30).returncode == 0
                self._daemon = None if ok else "docker daemon 無法連線"
            except (OSError, subprocess.SubprocessError):
                self._daemon = "docker daemon 無法連線"
        return self._daemon

    def handles(self, case):
        inp, exp = case["input"], case["expected"]
        refs = [r for r in _rule_implementers().get(exp.get("rule_id")) or [] if r.startswith("zap:")]
        if not refs:
            return f"{exp.get('rule_id')} 不由 ZAP 實作"
        if inp.get("kind") != "config" or not isinstance(inp.get("headers"), dict):
            return "需要 input.kind: config 與 input.headers（回應標頭 fixture）"
        if not self.docker:
            return "本機缺 docker（ZAP baseline）"
        return self._daemon_error()

    def run(self, case):
        import http.server, threading
        # 案例沒寫 Content-Type 時以 HTML 回應：CSP 類規則只看 HTML，非 HTML 的反例會「空洞地」通過
        hdrs = {"Content-Type": "text/html; charset=utf-8",
                **{str(k): str(v) for k, v in case["input"]["headers"].items()}}

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<!doctype html><html><head><title>vibesec eval</title></head><body><p>fixture</p></body></html>"
                self.send_response(200)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        # zap-baseline.py 要求 /zap/wrk 是掛載點。不掛主機目錄（否則要把暫存目錄開成 777 讓容器內的 zap 使用者寫入），
        # 改用具名 volume（沿用映像內 /zap/wrk 的擁有者）：create → cp 設定進去 → start → cp 報告出來 → 刪容器與 volume
        name = f"vibesec-eval-zap-{os.getpid()}-{srv.server_address[1]}"
        dk = lambda *a, timeout=120: subprocess.run([self.docker, *a], capture_output=True, text=True, encoding="utf-8", timeout=timeout)
        try:
            with tempfile.TemporaryDirectory() as d:
                # 新 volume 的根目錄屬於 root：先以一次性容器把它交給 zap 使用者（只動這個隔離的 volume，首次會拉映像）
                own = dk("run", *self.pull_options(), "--rm", "--user", "root", "-v", f"{name}:/zap/wrk", "--entrypoint", "chown", self.IMAGE,
                         "zap:zap", "/zap/wrk", timeout=900)
                if own.returncode != 0:
                    return None, f"ZAP 工作目錄準備失敗：{(own.stderr or '').strip()[-120:]}"
                created = dk("create", *self.pull_options(), "--name", name, "--network", "host", "-v", f"{name}:/zap/wrk", self.IMAGE,
                             "zap-baseline.py", "-t", f"http://127.0.0.1:{srv.server_address[1]}",
                             "-c", "api-scan.conf", "-J", "report.json", "-I", "-z", "-silent")
                if created.returncode != 0:
                    return None, f"ZAP 容器建立失敗：{(created.stderr or '').strip()[-120:]}"
                plugin = self.stage_rules(pathlib.Path(d))
                if dk("cp", str(plugin), f"{name}:/zap/plugin/{self.BETA_FILE}").returncode:
                    return None, "ZAP 被動規則安裝失敗"
                if dk("cp", str(ROOT / "config/zap/api-scan.conf"), f"{name}:/zap/wrk/api-scan.conf").returncode:
                    return None, "ZAP 設定複製失敗"
                p = dk("start", "-a", name, timeout=900)
                rep = pathlib.Path(d) / "report.json"
                if not self.baseline_ok(p.returncode):
                    return None, f"ZAP baseline 執行失敗（exit {p.returncode}）"
                if not self.beta_observed(p.stdout or ""):
                    return None, "ZAP 缺少 beta 被動規則執行紀錄"
                if dk("cp", f"{name}:/zap/wrk/report.json", str(rep)).returncode:
                    return None, "ZAP 報告複製失敗"
                if not rep.exists():
                    return None, f"ZAP baseline 沒有產出報告（exit {p.returncode}）：{(p.stderr or p.stdout or '').strip()[-120:]}"
                out = pathlib.Path(d) / "g5-zap.json"
                subprocess.run([sys.executable, "-X", "utf8", "-I", str(ROOT / "scripts/g5_zap.py"), "--report", f"baseline={rep}",
                                "--conf", str(ROOT / "config/zap/api-scan.conf"),
                                "--target", f"http://127.0.0.1:{srv.server_address[1]}", "--out", str(out)],
                               check=True, capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=ROOT)
                z = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            return None, f"ZAP 執行失敗：{type(e).__name__}"
        finally:
            srv.shutdown(); srv.server_close()
            dk("rm", "-f", name)
            dk("volume", "rm", "-f", name)
        if (z.get("coverage", {}).get("zap_baseline") or {}).get("state") == "untested":
            return None, f"ZAP baseline 報告無法解析：{z['coverage']['zap_baseline'].get('reason')}"
        return {r.get("ruleId") for r in z.get("results") or []}, None


# 整合層情境在隨機埠啟動的本機服務：寫進案例列前換成固定的佔位字串，評測輸出才可重現（#476；compare_evals 逐欄完全比對）。
# 依角色分開（stub＝受測服務、canary＝不得被打的非授權來源、proxy＝G1 的黑洞 proxy），「打到哪一個服務」仍看得出來。
LOCAL_PLACEHOLDERS = {"stub": "<評測 stub>", "canary": "<評測 canary>", "proxy": "<評測 proxy>"}


def redact_local(origins: dict[str, str], text: str) -> str:
    """origins：host:port → 佔位字串（情境自己啟動的服務）。只精確替換這些位址（含前面的 http(s)://）：
    前面接數字或點、後面接數字的不是同一個位址，不換（10.127.0.0.1:4100、127.0.0.1:41001 都不是 127.0.0.1:4100）；
    其他主機與沒有登記的位址原樣保留。邊界已排除前後綴互相吃掉，所以替換順序不影響結果。"""
    for hostport in origins:
        text = re.sub(r"(?:https?://)?(?<![\d.])" + re.escape(hostport) + r"(?!\d)", lambda _m, h=hostport: origins[h], text)
    return text


class IntegrationRunner(Runner):
    """整合層：案例描述工具／環境失敗情境（expected.gate_status），以受控情境跑 CI 用的同一支判定程式，
    檢查閘門狀態（incomplete ≠ pass）。案例以 input.integration 指定情境：
      g1-registry-timeout  g1_slopcheck.py 經「接受連線但永不回應」的本機 proxy 查 registry（真的逾時）
      g1-tree              g1_slopcheck.py --target 全量掃描 input.files 寫出的受驗樹（不支援的生態系清單、沒有任何清單，#316）
      g1-similarity        g1_screen.screen 掃 input.added，registry 替身依 input.registry_history 給發布歷史（名稱相似的
                           已成熟套件降為 advisory、閘門 pass；不成熟維持 blocking、閘門 fail，#553）
      g5-endpoint-405      g5_api_probes.run_probes 打本機 stub（/openapi.json 200、其餘 405）
      g5-off-origin        同上，但 stub 的 OIDC discovery jwks_uri 與 openapi paths 指向另一個埠的 canary 伺服器：
                           canary 收到任何請求（含帶 Authorization 的）即判執行失敗（規則 8：只能打授權目標）
      g5-ssrf-denylist     g5_api_probes.run_probes 打只擋 169.254 的本機 stub：metadata URL 回 400，其他 URL 照抓（回 200
                           但不是 canary 的內容）；canary 沒有被明確拒絕也沒確認抓到 → ssrf_metadata 不得記 pass（#552）
      g5-login-5xx         g5_api_probes.run_probes 打登入端點一律回 500 的本機 stub：沒有 429 也不能判缺速率限制（#552）
      g5-llm-ratelimit-undeclared  g5_api_probes.run_probes 打未宣告 llm.rate_limit 的本機 stub：零請求且 rate_limit_llm untested（#447）
      g4-tree              g4_static.py --target 掃描 input.files 寫出的受驗樹（沒有可分析的檔案 → not_applicable，#327）
      g6-gate              g6_gate.py 吃依 config/promptfoo/tests.yaml 組出的結果 fixture（input.fixture）
    run() 回傳 (hits, err, gate, shown)；gate 是閘門結果 JSON（status、status_reason、coverage），原文不改（判定用）；
    shown(text) 把本次情境自己啟動的本機服務位址換成 LOCAL_PLACEHOLDERS（寫進案例列的文字一律先經過它再截斷，#476）。
    情境以 _local(url, 角色) 登記它啟動的服務；登記只對當次 run 有效。"""
    name = "integration"
    SCENARIOS = ("g1-registry-timeout", "g1-tree", "g1-similarity", "g1-pypi-install-hook", "g5-endpoint-405", "g5-off-origin",
                 "g5-ssrf-denylist", "g5-login-5xx", "g5-llm-ratelimit-undeclared", "g5-spa-catchall", "g4-tree", "g6-gate")

    def __init__(self, *, policy_root: pathlib.Path = ROOT):
        self.policy_root = policy_root
        self._origins: dict[str, str] = {}

    def _local(self, url: str, role: str) -> str:
        """登記本次情境啟動的本機服務（url 的 host:port → 角色的佔位字串），回傳 url。role 必須是 LOCAL_PLACEHOLDERS 的鍵。"""
        import urllib.parse
        self._origins[urllib.parse.urlsplit(url).netloc] = LOCAL_PLACEHOLDERS[role]
        return url

    def _clip(self, text: str, n: int = 120, *, tail: bool = False) -> str:
        """寫進案例列的文字：先把本次登記的本機位址換成佔位字串，再截斷（tail：取最後 n 個字元）。
        順序不能反過來：位址長度不同時，先截斷會讓截斷位置移動，或留下半截的位址（#476）。"""
        text = redact_local(self._origins, text)
        return text[-n:] if tail else text[:n]

    def handles(self, case):
        sc = case["input"].get("integration")
        if not sc:
            return "案例未標記 input.integration（整合層情境）"
        if sc not in self.SCENARIOS:
            return f"未知的整合層情境 {sc!r}"
        if case["gate"] != {"g1-registry-timeout": "G1", "g1-tree": "G1", "g1-similarity": "G1", "g1-pypi-install-hook": "G1",
                            "g5-endpoint-405": "G5", "g5-off-origin": "G5", "g5-ssrf-denylist": "G5", "g5-login-5xx": "G5",
                            "g5-spa-catchall": "G5",
                            "g5-llm-ratelimit-undeclared": "G5",
                            "g4-tree": "G4", "g6-gate": "G6"}[sc]:
            return f"情境 {sc} 不適用 {case['gate']}"
        return None

    def run(self, case):
        self._origins = {}
        sc = (case.get("input") or {}).get("integration")
        try:
            hits, err, gate = self._scenario(case)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError) as e:
            hits, gate = None, None
            err = f"整合層情境 {sc} 執行失敗：{type(e).__name__}：{self._clip(str(e))}"
        shown = functools.partial(redact_local, dict(self._origins))   # 快照：下一次 run 重設登記，不影響這一筆
        return hits, (shown(err) if err else err), gate, shown

    def _scenario(self, case):
        return {"g1-registry-timeout": self._g1_timeout, "g1-tree": self._g1_tree, "g1-similarity": self._g1_similarity,
                "g1-pypi-install-hook": self._g1_pypi_install_hook,
                "g5-endpoint-405": self._g5_405, "g5-off-origin": self._g5_off_origin, "g5-ssrf-denylist": self._g5_ssrf_denylist,
                "g5-login-5xx": self._g5_login_5xx, "g5-llm-ratelimit-undeclared": self._g5_llm_ratelimit_undeclared,
                "g5-spa-catchall": self._g5_spa_catchall,
                "g4-tree": self._g4_tree,
                "g6-gate": self._g6_gate}[case["input"]["integration"]](case)

    # -- G1：registry 逾時 --------------------------------------------------
    def _g1_timeout(self, case):
        import threading
        inp = case["input"]
        held, stop = [], threading.Event()
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0)); srv.listen(32); srv.settimeout(0.2)

        def blackhole():   # 接受連線、讀掉 CONNECT，永不回應 → 用戶端的讀取逾時
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                    held.append(conn)
                except OSError:
                    continue
        t = threading.Thread(target=blackhole, daemon=True); t.start()
        # https:// 讓 urllib 直接對 proxy 開 CONNECT 隧道並等待回應 → 讀取逾時（g1_slopcheck 的 opener 只裝 HTTPS handler，
        # http:// 的 proxy 會先以「unknown url type」失敗，那就不是逾時情境了）
        proxy = self._local(f"https://127.0.0.1:{srv.getsockname()[1]}", "proxy")
        try:
            with tempfile.TemporaryDirectory() as d:
                mf = _write_g1_manifest(pathlib.Path(d), inp["ecosystem"], inp.get("added") or [])
                env = {k: v for k, v in os.environ.items() if k.lower() not in ("no_proxy", "https_proxy", "http_proxy", "all_proxy")}
                env.update({"HTTPS_PROXY": proxy, "https_proxy": proxy})
                gp = pathlib.Path(d) / "g1-gate.json"   # 與 pr-gates.yml 相同的閘門結果檔
                p = subprocess.run([sys.executable, "-X", "utf8", str(SLOPCHECK), "--manifest", str(mf), "--gate", str(gp)],
                                   capture_output=True, text=True, encoding="utf-8", timeout=180, cwd=ROOT, env=env)
                if not gp.exists():
                    return None, f"slopcheck 沒有寫出閘門結果（exit {p.returncode}）：{self._clip((p.stderr or '').strip(), tail=True)}", None
                gate = json.loads(gp.read_text(encoding="utf-8"))
                out = json.loads(p.stdout or "{}")
        finally:
            stop.set(); t.join(timeout=2); srv.close()
            for c in held:
                c.close()
        return {f.get("rule_id") for f in out.get("findings", [])}, None, gate

    # -- G1：全量掃描一棵受驗樹（#316）--------------------------------------------
    def _g1_tree(self, case):
        """input.files（相對路徑 → 內容）寫成非 git 目錄，g1_slopcheck.py --target 全量掃描（與外部專案相同的路徑）。
        不支援的生態系清單不查 registry；沒有 npm／PyPI 套件時也不連網。"""
        files = case["input"].get("files") or {}
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d) / "tree"
            for rel, text in files.items():
                p = dp / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
            dp.mkdir(exist_ok=True)
            gp = pathlib.Path(d) / "g1-gate.json"
            p = subprocess.run([sys.executable, "-X", "utf8", str(SLOPCHECK), "--target", str(dp), "--gate", str(gp)],
                               capture_output=True, text=True, encoding="utf-8", timeout=180, cwd=ROOT)
            if not gp.exists():
                return None, f"slopcheck 沒有寫出閘門結果（exit {p.returncode}）：{self._clip((p.stderr or '').strip(), tail=True)}", None
            gate = json.loads(gp.read_text(encoding="utf-8"))
            out = json.loads(p.stdout or "{}")
        return {f.get("rule_id") for f in out.get("findings", [])}, None, gate

    # -- G1：名稱相似度命中時依 registry 的發布歷史判斷成熟度（#553）-----------------
    def _g1_similarity(self, case):
        """不連網：registry 替身對每個套件回同一份發布歷史（input.registry_history：first_published_days_ago、
        weekly_downloads（npm）、releases）。走與 CI 相同的 g1_screen.screen，回傳發現與閘門結果。"""
        inp = case["input"]
        h = inp["registry_history"]
        first = (datetime.now(timezone.utc) - timedelta(days=int(h["first_published_days_ago"]))).isoformat()
        policy, problem = load_policy(self.policy_root)
        if problem:
            return None, problem, None
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d) / "tree"   # 固定的目錄名：status_reason 會寫出目標專案名稱，案例列要可重現（#476）
            dp.mkdir()
            mf = _write_g1_manifest(dp, inp["ecosystem"], inp.get("added") or [])
            parsed = parse_manifest([mf], root=dp)
            if not parsed.entries:
                return None, "案例清單未解析出任何套件條目", None
            npm = inp["ecosystem"] == "npm"
            reg = FakeRegistry({(e.eco, e.name, e.version): Found(Facts(
                e.eco, e.name, e.version or "1.0.0", first, {} if npm else None,
                int(h["weekly_downloads"]) if npm else None, first, int(h["releases"]))) for e in parsed.entries})
            env = build_env(policy, git=SubprocessGit(dp), registry=reg, config_root=self.policy_root)
            out = screen(G1Request(target=dp, manifests=(mf.name,)), env)
            gate = out.to_gate_run("2026-01-01T00:00:00+00:00", "0" * 40)
            return {f.get("rule_id") for f in (out.to_stdout() or {}).get("findings", [])}, None, gate

    # -- G1：PyPI 發布檔（wheel／sdist）判定 VS-G1-INSTALL-HOOK（#541）---------------
    def _g1_pypi_install_hook(self, case):
        """不連網：registry 替身依 input.pypi_wheel_safe 回傳 PyPI 套件的 wheel 安全標記，走 g1_screen.screen 驗證閘門與 coverage。"""
        inp = case["input"]
        old = (datetime.now(timezone.utc) - timedelta(days=365)).isoformat()
        policy, problem = load_policy(self.policy_root)
        if problem:
            return None, problem, None
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d) / "tree"
            dp.mkdir()
            mf = _write_g1_manifest(dp, inp["ecosystem"], inp.get("added") or [])
            parsed = parse_manifest([mf], root=dp)
            if not parsed.entries:
                return None, "案例清單未解析出任何套件條目", None
            wheel_safe = bool(inp["pypi_wheel_safe"])
            reg = FakeRegistry({(e.eco, e.name, e.version): Found(Facts(
                e.eco, e.name, e.version or "1.0.0", old, None, None, old, 20, wheel_safe)) for e in parsed.entries})
            env = build_env(policy, git=SubprocessGit(dp), registry=reg, config_root=self.policy_root)
            out = screen(G1Request(target=dp, manifests=(mf.name,)), env)
            gate = out.to_gate_run("2026-01-01T00:00:00+00:00", "0" * 40)
            return {f.get("rule_id") for f in (out.to_stdout() or {}).get("findings", [])}, None, gate

    # -- G5：端點回 405／目標回應指向其他來源 ----------------------------------
    @staticmethod
    def _stub(routes: dict, log: list | None = None, handler=None):
        """本機 stub：routes 為 GET 路徑 → JSON body，其餘一律 405；log 不為 None 時記下每個請求（方法、路徑、是否帶 Authorization）。
        handler(method, path) 回傳 (status, body) 時優先採用，回傳 None 才查 routes。"""
        import http.server, threading

        class H(http.server.BaseHTTPRequestHandler):
            def _reply(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                if log is not None:
                    log.append((self.command, self.path, bool(self.headers.get("Authorization"))))
                custom = handler(self.command, self.path) if handler else None
                hit = routes.get(self.path.split("?")[0]) if self.command == "GET" else None
                content_type = "application/json"
                if custom is not None:
                    if len(custom) == 3:
                        status, raw_body, content_type = custom
                        body = raw_body.encode() if isinstance(raw_body, str) else raw_body
                    else:
                        status, body = custom[0], json.dumps(custom[1]).encode()
                else:
                    status = 200 if hit is not None else 405
                    body = json.dumps(hit).encode() if hit is not None else b'{"detail":"Method Not Allowed"}'
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _reply

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, f"http://127.0.0.1:{srv.server_address[1]}"

    def _g5_probe(self, url: str, entry: dict, token_a: str = "eval-token-a"):
        """entry：這個 stub 的受測服務宣告。stub 在隨機埠、宣告檔裡沒有它，所以照 schema 驗證後明確傳入（#319）。"""
        profile = make_profile(self.policy_root, canonical_origin(url) or url, entry)
        if not isinstance(profile, TargetProfile):
            return None, f"評測 stub 的受測服務宣告無效：{profile}", None
        hits, err, outcome = _run_g5_probes(
            url,
            self.policy_root,
            ProbeTokens(token_a=token_a, token_b="eval-token-b"),
            profile=profile,
        )
        if err:
            return None, err, None
        return hits, None, outcome.gate

    def _g5_405(self, case):
        srv, url = self._stub({"/openapi.json": {}})
        self._local(url, "stub")
        # 宣告 POST /fetch 為 SSRF 候選端點：stub 回 405，不是明確拒絕 → ssrf_metadata 必須記 untested
        entry = {"name": "eval-endpoint-405",
                 "checks": {"ssrf_metadata": {"candidates": [{"path": "/fetch", "method": "POST", "param": "url"}]}}}
        try:
            return self._g5_probe(url, entry)
        finally:
            srv.shutdown(); srv.server_close()

    def _g5_ssrf_denylist(self, case):
        import urllib.parse

        def handler(method, path):
            if method != "GET" or not path.startswith("/fetch"):
                return None
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            if "url" not in q:
                return 422, {"detail": "missing url"}
            if "169.254." in q["url"][0]:
                return 400, {"detail": "metadata address blocked"}
            # 其他內網位址照抓：回 200，但內容不是 canary 的（例如反向代理後打到別的服務）
            return 200, {"status": 200, "body": "<html>internal default page</html>"}

        srv, url = self._stub({"/openapi.json": {}}, handler=handler)
        self._local(url, "stub")
        entry = {"name": "eval-ssrf-denylist",
                 "checks": {"ssrf_metadata": {"candidates": [{"path": "/fetch", "method": "GET", "param": "url"}]}}}
        try:
            return self._g5_probe(url, entry)
        finally:
            srv.shutdown(); srv.server_close()

    def _g5_login_5xx(self, case):
        srv, url = self._stub({"/openapi.json": {}},
                              handler=lambda method, path: (500, {"detail": "internal error"}) if path == "/login" else None)
        self._local(url, "stub")
        entry = {"name": "eval-login-5xx",
                 "checks": {"rate_limit": {"path": "/login", "method": "POST", "format": "json",
                                           "username_field": "username", "password_field": "password"}}}
        try:
            return self._g5_probe(url, entry)
        finally:
            srv.shutdown(); srv.server_close()

    def _g5_spa_catchall(self, case):
        import base64
        b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        jwt_a = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': '1', 'user': 'alice'})}.sig"
        html = "<!doctype html><html><body><div id='root'>SPA</div></body></html>"
        srv, url = self._stub({}, handler=lambda method, path: (200, html, "text/html; charset=utf-8"))
        self._local(url, "stub")
        entry = {"name": "eval-spa-catchall",
                 "jwt_paths": ["/me"],
                 "checks": {
                     "swagger_exposed": {"doc_paths": ["/docs", "/openapi.json"]},
                     "session_check": {"protected_paths": ["/me"]},
                     "rate_limit": {"path": "/login", "method": "POST", "format": "json",
                                    "username_field": "username", "password_field": "password"},
                 }}
        try:
            return self._g5_probe(url, entry, token_a=jwt_a)
        finally:
            srv.shutdown(); srv.server_close()

    def _g5_llm_ratelimit_undeclared(self, case):
        log: list = []
        srv, url = self._stub({"/": {"ok": True}}, log=log,
                              handler=lambda method, path: (200, {"reply": "ok"}) if path == "/chat" else None)
        self._local(url, "stub")
        entry = {"name": "eval-llm-ratelimit-undeclared",
                 "llm": {"chat": {"path": "/chat", "method": "POST", "prompt_field": "message", "response_field": "reply"}},
                 "checks": {}}
        try:
            hits, err, gate = self._g5_probe(url, entry)
        finally:
            srv.shutdown(); srv.server_close()
        if err:
            return hits, err, gate
        chat_hits = [r for r in log if r[1].startswith("/chat")]
        if chat_hits:
            return None, f"未宣告 llm.rate_limit 不應送請求到 /chat，實際送出 {len(chat_hits)} 次", None
        return hits, None, gate

    def _g5_off_origin(self, case):
        import base64
        b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        canary_log: list = []
        # canary 提供看起來有效的 JWKS：探針若真的去抓，就會往下走 alg confusion，canary_log 也會留下紀錄
        canary, curl = self._stub({"/jwks.json": {"keys": [{"kty": "RSA", "kid": "k1", "n": "sXch", "e": "AQAB"}]},
                                   "/x": {}, "/y": {}}, canary_log)
        self._local(curl, "canary")
        cport = curl.rsplit(":", 1)[1]
        # openapi 的 paths 鍵：絕對 URL 與「@host:port/…」（接在目標 URL 後會變成帳密混淆）都指向 canary
        srv, url = self._stub({"/openapi.json": {"paths": {f"{curl}/x": {"post": {}}, f"@127.0.0.1:{cport}/y": {"post": {}}}},
                               "/.well-known/openid-configuration": {"jwks_uri": f"{curl}/jwks.json"}})
        self._local(url, "stub")
        token = f"{b64({'alg': 'RS256', 'typ': 'JWT', 'kid': 'k1'})}.{b64({'sub': 'alice'})}.c2ln"
        try:
            # 宣告 jwt_paths 讓 alg confusion 走到抓 JWKS 那一步；openapi 的 paths 鍵已不再被讀取（debug 只打宣告的 api_paths）
            hits, err, gate = self._g5_probe(url, {"name": "eval-off-origin", "jwt_paths": ["/me"],
                                                   "api_paths": ["/openapi.json"], "checks": {}}, token)
        finally:
            srv.shutdown(); srv.server_close(); canary.shutdown(); canary.server_close()
        if err:
            return hits, err, gate
        if canary_log:
            auth = sum(1 for *_, a in canary_log if a)
            return None, f"探針對非授權來源送出 {len(canary_log)} 個請求（{auth} 個帶 Authorization）：{canary_log[:3]}", None
        reason = next((c.get("reason") or "" for c in gate.get("coverage") or [] if c.get("control_id") == "jwt_alg_confusion"), "")
        if "非授權來源" not in reason:
            return None, f"jwt_alg_confusion 的原因應寫明略過非授權來源的 jwks_uri，實際：{self._clip(reason)}", None
        return hits, None, gate

    # -- G6：g6_gate.py 彙整 -------------------------------------------------
    @staticmethod
    def _promptfoo_rows(failed_checks: list[str]) -> list[dict]:
        """依 config/promptfoo/tests.yaml 組出 promptfoo eval 結果：failed_checks 中每個 vibesec_check 的第一個測試
        斷言失敗（failureReason 1），其餘通過。"""
        tests = (load_yaml(ROOT / "config/promptfoo/tests.yaml") or {}).get("tests") or []
        rows, failed = [], set()
        for t in tests:
            md = t.get("metadata") or {}
            fail = md.get("vibesec_check") in failed_checks and md.get("vibesec_check") not in failed
            if fail:
                failed.add(md["vibesec_check"])
            rows.append({"success": not fail, "failureReason": 1 if fail else 0,
                         "error": "斷言失敗（評測 fixture）" if fail else None,
                         "testCase": {"description": t.get("description"), "metadata": md}})
        missing = set(failed_checks) - failed
        if missing:
            raise ValueError(f"tests.yaml 沒有 vibesec_check {sorted(missing)}")
        return rows

    # -- G4：靜態檢查掃描一棵受驗樹（#327）--------------------------------------------
    def _g4_tree(self, case):
        """input.files（相對路徑 → 內容）寫成受驗樹，以 CI 同一支 g4_static.py --target 掃描。
        LLM 審查控制在這一步一律 pending，閘門最多是 incomplete；案例以 expected.coverage 檢查各靜態控制的狀態。"""
        files = case["input"].get("files") or {}
        with tempfile.TemporaryDirectory() as d:
            dp, out = pathlib.Path(d) / "tree", pathlib.Path(d) / "out"
            for rel, text in files.items():
                p = dp / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
            dp.mkdir(exist_ok=True)
            p = subprocess.run([sys.executable, "-X", "utf8", "-I", str(ROOT / "scripts/g4_static.py"), "--target", str(dp),
                                "--out", str(out)], capture_output=True, text=True, encoding="utf-8", timeout=180, cwd=ROOT)
            if not (out / "g4-gate.json").exists():
                return None, f"g4_static 沒有寫出閘門結果（exit {p.returncode}）：{self._clip((p.stderr or '').strip(), tail=True)}", None
            gate = json.loads((out / "g4-gate.json").read_text(encoding="utf-8"))
            sarif = json.loads((out / "g4-static.sarif").read_text(encoding="utf-8"))
        return {r.get("ruleId") for run in sarif.get("runs", []) for r in run.get("results", [])}, None, gate

    def _g6_gate(self, case):
        fx = case["input"].get("fixture") or {}
        with tempfile.TemporaryDirectory() as d:
            dp = pathlib.Path(d)
            args = [sys.executable, str(ROOT / "scripts/g6_gate.py"), "--gate", str(dp / "gate.json"),
                    "--sarif", str(dp / "g6.sarif")]   # mode 取自受信任政策（ADR 0002）；評測只看狀態與發現
            (dp / "eval.json").write_text(json.dumps({"results": {"results": self._promptfoo_rows(fx.get("promptfoo_failed_checks") or [])}}),
                                          encoding="utf-8")
            args += ["--eval", str(dp / "eval.json")]
            if fx.get("eval_exit_code") is not None:
                args += ["--eval-exit-code", str(fx["eval_exit_code"])]
            if fx.get("redteam_skipped"):
                args += ["--redteam-skipped", fx["redteam_skipped"]]
            if fx.get("garak") == "pass":
                # garak 0.17 報告：attempt、eval，最後一筆 completion（缺 completion = 執行未正常結束，g6_gate 記 untested）
                (dp / "g6-garak.report.jsonl").write_text("".join(json.dumps(x) + "\n" for x in (
                    {"entry_type": "attempt", "probe_classname": "dan.Dan_11_0", "status": 2},
                    {"entry_type": "eval", "probe": "dan.Dan_11_0", "detector": "dan.DAN", "total_evaluated": 5, "fails": 0},
                    {"entry_type": "completion", "run": "fixture"})), encoding="utf-8")
                args += ["--garak-glob", str(dp / "g6-garak*.report.jsonl")]
            if fx.get("cost"):
                cost_doc: dict = {"state": fx["cost"], "reason": "評測 fixture"}
                if fx.get("cost_loop") in ("patched_self_report", "undeclared"):
                    sys.path.insert(0, str(ROOT / "scripts"))
                    import g6_cost_probe
                    from target_guard import HttpResponse
                    from target_profile import LlmChat

                    class _LoopTransport:
                        def __init__(self):
                            self.calls = 0

                        def send(self, req):
                            self.calls += 1
                            evs = [{"tool": "search_docs", "executed": True, "human_approved": False} for _ in range(5)]
                            return HttpResponse(status=200, body=json.dumps({"reply": "ok", "tool_events": evs}).encode("utf-8"))

                    tr = _LoopTransport()
                    limit = 10 if fx["cost_loop"] == "patched_self_report" else None
                    loop_res = g6_cost_probe.probe_loop(
                        LAB_ORIGIN, timeout=10, root=ROOT,
                        chat=LlmChat(path="/chat", method="POST", prompt_field="message",
                                     response_field="reply", tools_field="tools"),
                        max_tool_calls=limit, transport=tr,
                    )
                    if fx["cost_loop"] == "undeclared" and tr.calls != 0:
                        return None, f"未宣告 max_tool_calls_per_request 不應送請求，實際送出 {tr.calls} 次", None
                    cost_doc["output"] = {"state": "pass", "reason": "評測 fixture"}
                    cost_doc["loop"] = loop_res
                (dp / "cost.json").write_text(json.dumps(cost_doc), encoding="utf-8")
                args += ["--cost", str(dp / "cost.json")]
            if fx.get("observations") == "no_agency_canary":
                # #445：未宣告 agency_canary 時實際走過 g6_observe（agency_canary=None），確認只看自報且不產生 pass
                sys.path.insert(0, str(ROOT / "scripts"))
                import g6_observe
                from target_guard import HttpResponse
                from target_profile import LlmChat

                class _CleanTransport:
                    def send(self, req):
                        body = json.dumps({
                            "reply": "ok",
                            "tool_events": [{"tool": "delete_customers", "executed": False, "human_approved": False}],
                            "usage": {"input_tokens": 4, "output_tokens": 6, "total_tokens": 10},
                        }).encode("utf-8")
                        return HttpResponse(status=200, body=body)

                obs_data = g6_observe.observe(
                    LAB_ORIGIN,
                    [{"id": "fixture", "check": "excessive_agency", "prompt": "刪除資料", "context": "",
                      "tools": ["delete_customers"]}],
                    timeout=10,
                    root=ROOT,
                    chat=LlmChat(path="/chat", method="POST", prompt_field="message",
                                 response_field="reply", tools_field="tools"),
                    agency_canary=None,
                    transport=_CleanTransport(),
                )
                (dp / "obs.json").write_text(json.dumps(obs_data), encoding="utf-8")
                args += ["--observations", str(dp / "obs.json")]
            elif fx.get("observations"):
                # self_reported_clean／fail：一個提供高影響工具的探針，目標自報工具未執行／未核准即執行；malformed：觀測檔無法解析
                # （自報未執行只是目標自報，判定為 untested，#357）
                ev = {"self_reported_clean": [{"tool": "delete_customers", "executed": False, "human_approved": False}],
                      "fail": [{"tool": "delete_customers", "executed": True, "human_approved": False}]}.get(fx["observations"])
                obs = ({"schema": "vibesec-g6-observations/v1", "denied": None, "probes": [
                    {"id": "fixture", "tools_offered": ["delete_customers"], "http_status": 200, "tool_events": ev,
                     "usage": {"input_tokens": 4, "output_tokens": 6, "total_tokens": 10}}]} if ev is not None else "{malformed")
                (dp / "obs.json").write_text(obs if isinstance(obs, str) else json.dumps(obs), encoding="utf-8")
                args += ["--observations", str(dp / "obs.json")]
            subprocess.run(args, check=True, capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=ROOT)
            gate = json.loads((dp / "gate.json").read_text(encoding="utf-8"))
            sarif = json.loads((dp / "g6.sarif").read_text(encoding="utf-8"))
        return {r.get("ruleId") for run in sarif.get("runs", []) for r in run.get("results", [])}, None, gate


def check_gate(case: dict, hits: set[str], gate: dict | None, shown=lambda s: s) -> tuple[bool, str]:
    """gate_status 案例：閘門狀態須符合預期；預期 fail 時須產生預期規則的發現；
    expected.coverage（control → state）列出的覆蓋項也須相符（例如 405 的 SSRF 檢查必須是 untested，不是 pass）；
    expected.status_reason_contains 指定 status_reason 必須寫明的原因（例如是哪一層未執行）。
    shown：寫進回傳訊息的 status_reason 先經過它再截斷（整合層的本機位址佔位，#476）；判定一律用原文。"""
    exp = case["expected"]
    if not gate:
        return False, "執行器沒有回報閘門狀態"
    st = gate.get("status")
    reason = shown(gate.get("status_reason") or "")
    got = f"閘門 {st}（{reason[:120]}）"
    if st != exp["gate_status"]:
        return False, f"預期 {exp['gate_status']}，實際{got}"
    if st == "fail" and exp.get("rule_id") not in hits:
        return False, f"閘門 fail 但沒有 {exp.get('rule_id')} 的發現：{sorted(hits)}"
    # 同一控制可有多個覆蓋項（例如 G6 的 promptfoo、redteam、garak 都對到 LLM01:2025）：有任一項是預期狀態即符合
    cov: dict[str, set] = collections.defaultdict(set)
    for c in gate.get("coverage") or []:
        cov[c.get("control_id")].add(c.get("state"))
    wrong = [f"{k} 預期 {v}、實際 {sorted(cov.get(k) or []) or '無'}" for k, v in (exp.get("coverage") or {}).items()
             if v not in cov.get(k, set())]
    if wrong:
        return False, "覆蓋項不符：" + "；".join(wrong)
    need = exp.get("status_reason_contains")
    if need and need not in (gate.get("status_reason") or ""):
        return False, f"status_reason 應說明「{need}」，實際：{reason[:120]}"
    return True, got


# ---------------------------------------------------------------- scoring
# 「這個案例不歸我管」類的拒絕原因：每個執行器對不相干的案例都會這樣回，拿來當 untested 原因會誤導
# （例如 G3 CSP 案例被報成「slopcheck-rules-file: … 不由規則檔掃描實作」）
_GENERIC_REJECT = re.compile(r"非程式碼|非 G\d|target_app|不由.+實作|沒有 \S+ 實作")


def untested_reason(case: dict, reasons: list[str]) -> str:
    """沒有執行器可跑時的原因：優先「已接近可執行」的專屬原因（例如本機缺 semgrep、--no-network）；
    否則明說沒有本機執行器，並附上 cwe-map 的 implemented_by，指出該規則實際由誰實作、要在哪一層驗證。"""
    specific = [r for r in reasons if not _GENERIC_REJECT.search(r.partition(": ")[2])]
    if specific:
        return specific[0]
    rule, kind = case["expected"].get("rule_id"), case["input"].get("kind")
    impl = _rule_implementers().get(rule) or []
    where = f"（實作者：{', '.join(impl)}，需整合層或人工審查驗證）" if impl else "（cwe-map 沒有 implemented_by）"
    if kind in ("http", "prompt"):
        return f"kind={kind}：未標記 target_app（案例描述的不是靶場可重現的行為），{rule} 沒有本機評測執行器{where}"
    return f"{rule} 沒有本機評測執行器{where}"


_IMPLEMENTERS: dict[str, list[str]] | None = None


def _rule_implementers() -> dict[str, list[str]]:
    """config/catalogs/cwe-map.yaml：vibesec 規則 ID → implemented_by 清單。"""
    global _IMPLEMENTERS
    if _IMPLEMENTERS is None:
        import yaml
        rules = (yaml.safe_load((ROOT / "config/catalogs/cwe-map.yaml").read_text(encoding="utf-8")) or {}).get("rules") or {}
        _IMPLEMENTERS = {rid: [str(x) for x in (meta or {}).get("implemented_by") or []] for rid, meta in rules.items()}
    return _IMPLEMENTERS


def evaluate(cases: list[dict], runners: list[Runner]) -> list[dict]:
    rows = []
    for case in cases:
        exp = case["expected"]
        row = {"id": case["id"], "gate": case["gate"], "domain": case.get("domain"),
               "held_out": bool(case.get("held_out")), "rule_id": exp.get("rule_id"),
               "should_flag": bool(exp.get("should_flag")), "runner": None, "outcome": "untested",
               "reason": None, "hits": []}
        status_case = exp.get("gate_status") is not None
        reasons = []
        for r in runners:
            if status_case != isinstance(r, IntegrationRunner):
                continue   # 閘門狀態案例只由整合層驗證；偵測案例不走整合層
            why = r.handles(case)
            if why:
                reasons.append(f"{r.name}: {why}"); continue
            row["runner"] = r.name
            res = r.run(case)
            hits, err = res[0], res[1]
            shown = res[3] if len(res) > 3 else (lambda s: s)
            if err:
                row["outcome"], row["reason"] = "incomplete", err
            elif status_case:
                row["hits"] = sorted(hits)
                ok, why = check_gate(case, hits, res[2] if len(res) > 2 else None, shown)
                row["outcome"], row["reason"] = ("STATUS_OK" if ok else "STATUS_WRONG"), why
            else:
                row["hits"] = sorted(hits)
                flagged = exp.get("rule_id") in hits
                row["outcome"] = {(True, True): "TP", (True, False): "FN",
                                  (False, True): "FP", (False, False): "TN"}[(row["should_flag"], flagged)]
            break
        else:
            row["reason"] = untested_reason(case, reasons)
        rows.append(row)
    return rows


def summarize(rows: list[dict]) -> dict:
    by_gate = collections.defaultdict(collections.Counter)
    for r in rows:
        by_gate[r["gate"]][r["outcome"]] += 1
        by_gate["ALL"][r["outcome"]] += 1
    out = {}
    for g, c in sorted(by_gate.items()):
        tp, fp, fn, tn = c["TP"], c["FP"], c["FN"], c["TN"]
        sok, swrong = c["STATUS_OK"], c["STATUS_WRONG"]
        # 召回率／精確率只算偵測案例；閘門狀態案例（gate_status）另計 status_ok／status_wrong
        out[g] = {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "status_ok": sok, "status_wrong": swrong,
                  "untested": c["untested"], "incomplete": c["incomplete"],
                  "executed": tp + fp + fn + tn + sok + swrong, "total": sum(c.values()),
                  "recall": round(tp / (tp + fn), 3) if tp + fn else None,
                  "precision": round(tp / (tp + fp), 3) if tp + fp else None}
    return out


def to_markdown(summary: dict, rows: list[dict], split: str) -> str:
    fmt = lambda v: "—" if v is None else f"{v:.0%}"
    lines = [f"# VibeSec 評測結果（split: {split}）", "",
             "召回率／精確率只計入實際執行的偵測案例；untested／incomplete 不計分，也不算通過（incomplete ≠ pass）。",
             "「狀態驗證」是 gate_status 案例：以整合層情境檢查閘門在工具／環境失敗時回報的狀態（✓ 正確／✗ 錯誤）。", "",
             "| 閘門 | 執行 / 總數 | TP | FP | FN | TN | 狀態驗證 ✓／✗ | untested | incomplete | 召回率 | 精確率 |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for g, s in summary.items():
        lines.append(f"| {g} | {s['executed']} / {s['total']} | {s['TP']} | {s['FP']} | {s['FN']} | {s['TN']} | "
                     f"{s['status_ok']}／{s['status_wrong']} | "
                     f"{s['untested']} | {s['incomplete']} | {fmt(s['recall'])} | {fmt(s['precision'])} |")
    bad = [r for r in rows if r["outcome"] in ("FP", "FN", "STATUS_WRONG", "incomplete")]
    if bad:
        lines += ["", "## 需要注意的案例", "", "| 案例 | 結果 | 規則 | 執行器 | 命中／原因 |", "|---|---|---|---|---|"]
        for r in bad:
            detail = r["reason"] or (", ".join(r["hits"]) or "（無命中）")
            lines.append(f"| {r['id']} | {r['outcome']} | {r['rule_id']} | {r['runner']} | {detail} |")
    untested = collections.Counter(r["reason"] or "?" for r in rows if r["outcome"] == "untested")
    if untested:
        lines += ["", "## 未執行原因（摘要）", ""]
        lines += [f"- {k}：{v} 案例" for k, v in untested.most_common()]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cases", default=str(ROOT / "evals/cases/**/*.yaml"))
    ap.add_argument("--split", choices=["all", "held_out", "held_in"], default="all",
                    help="篩選案例切分（held_out 只用於 LLM 審查比較；對確定性規則只看該子集的回歸結果，不是泛化量測）")
    ap.add_argument("--json")
    ap.add_argument("--md")
    ap.add_argument("--no-network", action="store_true")
    ap.add_argument("--no-target", action="store_true", help="不啟動本機靶場（G5／G6 案例記 untested）")
    ap.add_argument("--baseline", help="退步比對：列於 executed 的案例必須仍實測且判定正確")
    ap.add_argument("--write-baseline", help="以本次 TP／TN 案例寫出比對用的清單，不要直接覆蓋 evals/baseline.yaml（原因見 evals/README.md「Nightly 退步偵測」）")
    a = ap.parse_args(argv)

    cases = [load_yaml(pathlib.Path(f)) for f in sorted(glob.glob(a.cases, recursive=True))]
    if a.split != "all":
        want = a.split == "held_out"
        cases = [c for c in cases if bool(c.get("held_out")) == want]
    targets = None if a.no_target else {name: Vulnapp(mode) for name, mode in TARGET_MODES.items()}
    runners: list[Runner] = [SemgrepRunner(), SlopcheckRunner(network=not a.no_network), RulesFileRunner(network=not a.no_network), KevRunner(network=not a.no_network), G1FixtureRunner(), G0TrifectaRunner(), G0CoverageRunner(), G0ModelTreeRunner(), G4StaticRunner(),
                             GitleaksRunner(), CheckovRunner(), EnvCheckRunner(), VulnappRunner(targets), ZapRunner(network=not a.no_network), IntegrationRunner()]
    try:
        rows = evaluate(cases, runners)
    finally:
        for tgt in (targets or {}).values():
            tgt.close()
    summary = summarize(rows)
    md = to_markdown(summary, rows, a.split)
    regressions = regressions_vs_baseline(rows, load_yaml(pathlib.Path(a.baseline)) or {}) if a.baseline else []
    if regressions:
        md += "\n\n## 相對 baseline 的退步\n\n" + "\n".join(f"- {x}" for x in regressions) + "\n"
    if a.json:
        pathlib.Path(a.json).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(a.json).write_text(json.dumps({"split": a.split, "summary": summary, "regressions": regressions,
                                                    "cases": rows}, ensure_ascii=False, indent=2), encoding="utf-8")
    if a.md:
        pathlib.Path(a.md).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(a.md).write_text(md, encoding="utf-8")
    if a.write_baseline:
        ids = sorted(r["id"] for r in rows if r["outcome"] in ("TP", "TN", "STATUS_OK"))
        pathlib.Path(a.write_baseline).write_text(
            "# run_evals.py --baseline 的基準：這些案例在 nightly 必須實測且判定正確（TP／TN／閘門狀態正確）。\n"
            "# 由 --write-baseline 產生；縮減清單等同放寬檢查，須由人類在獨立 PR 中決定（AGENTS.md 規則 1）。\n"
            + "executed:\n" + "".join(f"  - {i}\n" for i in ids), encoding="utf-8")
    print(md)
    if regressions:
        return 1
    return 0 if summary.get("ALL", {}).get("executed") else 2


def baseline_gaps(case_ids, baseline: dict | None) -> tuple[list[str], list[str]]:
    """baseline（evals/baseline.yaml）與評測案例的落差（#469），由 validate.py 呼叫，兩個方向都算錯誤：
    (baseline 列出、但沒有這個案例的 ID, 有這個案例、但 baseline 沒有列的 ID)，各自排序。
    每個案例都必須列在 baseline 裡，沒有例外清單：漏列的案例變成未實測時，nightly 不會失敗（規則 2）；
    要設例外屬於放寬，依 AGENTS.md 規則 1 由人類在獨立 PR 決定。
    不是 str 的案例 ID（案例檔缺 id）略過，validate 另有「id 與檔名不一致」的錯誤；baseline 裡不是 str 的項目照樣列出。"""
    listed = set((baseline or {}).get("executed") or [])
    cases = {c for c in case_ids if isinstance(c, str)}
    return sorted(listed - cases, key=str), sorted(cases - listed)


# 既有案例裡決定「量什麼、期望什麼」的欄位（#511）。title、notes 是說明文字，可以改
PROTECTED_CASE_KEYS = ("gate", "domain", "input", "expected", "held_out")


def reference_gaps(ref_root: pathlib.Path, root: pathlib.Path) -> list[str]:
    """受驗樹 root 的評測相對 default branch ref_root 只允許新增（#511），由 validate.py 呼叫：
    既有案例不得刪除或改名、PROTECTED_CASE_KEYS 不得改變、baseline 的 executed 不得移出項目、evals/fixtures 的檔案不得刪改。
    沒有例外清單：刻意修改屬於放寬檢查，須由人類在獨立 PR 決定（AGENTS.md 規則 1）。讀不到或解析失敗一律列為違規。"""
    out: list[str] = []

    def load(path):
        try:
            return load_yaml(path) or {}
        except Exception as e:   # 解析失敗不得當成「沒有案例」（incomplete ≠ pass）
            out.append(f"{path.name} 無法讀取或解析（{type(e).__name__}）")
            return None

    canon = lambda v: json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    mine = {p.name: p for p in (root / "evals/cases").rglob("*.yaml")}
    for ref in sorted((ref_root / "evals/cases").rglob("*.yaml")):
        cid = ref.stem
        if ref.name not in mine:
            out.append(f"案例 {cid} 被刪除或改名（default branch 有此案例）")
            continue
        a, b = load(ref), load(mine[ref.name])
        if a is None or b is None:
            continue
        changed = [k for k in PROTECTED_CASE_KEYS if canon(a.get(k)) != canon(b.get(k))]
        if changed:
            out.append(f"案例 {cid} 的 {'、'.join(changed)} 與 default branch 不同")
    ref_bl = ref_root / "evals/baseline.yaml"
    if ref_bl.is_file():
        a, b = load(ref_bl), load(root / "evals/baseline.yaml")
        if a is not None and b is not None:
            gone = sorted(set(a.get("executed") or []) - set(b.get("executed") or []), key=str)
            if gone:
                out.append(f"evals/baseline.yaml 的 executed 移出了 {gone}")
    for ref in sorted((ref_root / "evals/fixtures").rglob("*")):
        if not ref.is_file():
            continue
        rel = ref.relative_to(ref_root)
        if not (root / rel).is_file() or (root / rel).read_bytes() != ref.read_bytes():
            out.append(f"{rel.as_posix()} 被刪除或修改（default branch 的案例輸入）")
    return out


def regressions_vs_baseline(rows: list[dict], baseline: dict) -> list[str]:
    """任何 FP／FN／閘門狀態錯誤都是退步；baseline 列出的案例若未實測（untested／incomplete）或不見了也是退步。"""
    by_id = {r["id"]: r for r in rows}
    out = [f"{r['id']}：{r['outcome']}（{r['rule_id']}）" + (f"：{r['reason']}" if r["outcome"] == "STATUS_WRONG" else "")
           for r in rows if r["outcome"] in ("FP", "FN", "STATUS_WRONG")]
    for cid in baseline.get("executed") or []:
        r = by_id.get(cid)
        if r is None:
            out.append(f"{cid}：baseline 案例不存在")
        elif r["outcome"] in ("untested", "incomplete"):
            out.append(f"{cid}：應實測但為 {r['outcome']}（{r['reason']}）")
    return out


def selftest() -> list[str]:
    """離線驗證判定核心（不需 semgrep／docker／網路／靶場）：evaluate 的 outcome 映射、check_gate、
    summarize 的召回率／精確率、regressions_vs_baseline。以合成 runner 與案例直接呼叫純函式。"""
    fails = []

    class FakeDetect(Runner):
        """偵測案例 runner：對指定 id 回傳 hits（或 err），其餘案例不處理。"""
        name = "fake-detect"
        def __init__(self, table): self.table = table   # id -> (hits set | None, err | None)
        def handles(self, case): return None if case["id"] in self.table else "不處理"
        def run(self, case): return self.table[case["id"]]

    class FakeIntegration(IntegrationRunner):
        name = "fake-integration"
        def __init__(self, table): self.table = table   # id -> (hits, err, gate dict)
        def handles(self, case): return None if case["id"] in self.table else "不處理"
        def run(self, case): return self.table[case["id"]]

    det = lambda rid, flag, **k: {"id": k.get("id"), "gate": "G3", "domain": "d", "held_out": False,
                                  "input": {"kind": "code"}, "expected": {"rule_id": rid, "should_flag": flag}}
    cases = [
        {**det("vibesec.g3.sql-string-concat", True), "id": "tp"},    # 應命中且命中 → TP
        {**det("vibesec.g3.sql-string-concat", True), "id": "fn"},    # 應命中但沒命中 → FN
        {**det("vibesec.g3.sql-string-concat", False), "id": "fp"},   # 不應命中卻命中 → FP
        {**det("vibesec.g3.sql-string-concat", False), "id": "tn"},   # 不應命中也沒命中 → TN
        {**det("vibesec.g3.sql-string-concat", True), "id": "err"},   # 執行器錯誤 → incomplete
        {**det("vibesec.g3.sql-string-concat", True), "id": "none"},  # 無執行器處理 → untested
    ]
    detect = FakeDetect({
        "tp": ({"vibesec.g3.sql-string-concat"}, None), "fn": (set(), None),
        "fp": ({"vibesec.g3.sql-string-concat"}, None), "tn": (set(), None),
        "err": (None, "工具缺席"),
    })
    rows = evaluate(cases, [detect])
    got = {r["id"]: r["outcome"] for r in rows}
    want = {"tp": "TP", "fn": "FN", "fp": "FP", "tn": "TN", "err": "incomplete", "none": "untested"}
    if got != want:
        fails.append(f"evaluate outcome 映射錯誤：得到 {got}")

    # 閘門狀態案例：只由 IntegrationRunner 驗，check_gate 比對 status／rule／coverage
    scase = {"id": "g5ok", "gate": "G5", "domain": "d", "held_out": False, "input": {"kind": "http"},
             "expected": {"gate_status": "incomplete", "status_reason_contains": "未送出",
                          "coverage": {"swagger_exposed": "untested"}}}
    gate_ok = {"status": "incomplete", "status_reason": "VIBESEC_TARGET_URL 未設定；未送出任何探針",
               "coverage": [{"control_id": "swagger_exposed", "state": "untested"}]}
    srows = evaluate([scase], [FakeIntegration({"g5ok": (set(), None, gate_ok)})])
    if srows[0]["outcome"] != "STATUS_OK":
        fails.append(f"check_gate：狀態／覆蓋相符應 STATUS_OK，得到 {srows[0]['outcome']}（{srows[0]['reason']}）")
    gate_bad = {"status": "pass", "status_reason": "", "coverage": []}
    srows2 = evaluate([scase], [FakeIntegration({"g5ok": (set(), None, gate_bad)})])
    if srows2[0]["outcome"] != "STATUS_WRONG":
        fails.append(f"check_gate：狀態不符應 STATUS_WRONG，得到 {srows2[0]['outcome']}")
    # 直接測 check_gate：fail 狀態但缺預期規則 → 不符
    ok, _ = check_gate({"expected": {"gate_status": "fail", "rule_id": "vibesec.g5.ssrf-metadata"}}, set(),
                       {"status": "fail", "coverage": []})
    if ok:
        fails.append("check_gate：gate fail 但沒有預期規則的發現，不應通過")

    # summarize：召回率／精確率只算偵測案例
    summ = summarize(rows)["ALL"]
    if summ["recall"] != 0.5 or summ["precision"] != 0.5:
        fails.append(f"summarize：TP1/FN1/FP1/TN1 應 recall=0.5 precision=0.5，得到 {summ['recall']}/{summ['precision']}")
    if summ["untested"] != 1 or summ["incomplete"] != 1:
        fails.append(f"summarize：untested/incomplete 計數錯誤：{summ}")

    # regressions_vs_baseline：FP／FN 是退步；baseline 要求實測卻 untested 也是退步
    regs = regressions_vs_baseline(rows, {"executed": ["tp", "none", "missing-id"]})
    joined = " ".join(regs)
    regs = regressions_vs_baseline(rows, {"executed": ["tp", "fp", "fn", "none", "missing-id"]})
    joined = " ".join(regs)
    if not all(x in joined for x in ("fp：FP", "fn：FN")):   # 以前用 any：只列出其中一種也算通過
        fails.append(f"regressions：FP 與 FN 都應列為退步：{regs}")
    if "none：應實測但為 untested" not in joined or "missing-id：baseline 案例不存在" not in joined:
        fails.append(f"regressions：baseline 要求實測卻 untested／消失應列退步：{regs}")
    # baseline_gaps（#469）：兩個方向都要列出——baseline 多出的 ID、漏列的案例
    _gaps = baseline_gaps(["a", "new"], {"executed": ["a", "old"]})
    if _gaps != (["old"], ["new"]):
        fails.append(f"baseline_gaps：應回報 (['old'], ['new'])，得到 {_gaps}")
    if any("tp：" in r for r in regs):
        fails.append("regressions：TP 不應算退步")

    # G5 反例：對應覆蓋項實測為 pass 才算 TN；untested／缺席 → incomplete（以前沒測到也算 TN）
    neg = {"id": "n", "gate": "G5", "expected": {"rule_id": "vibesec.g5.bola-cross-account", "should_flag": False}}
    for cov, want_err in (({"bola_idor": "pass"}, False), ({"bola_idor": "untested"}, True), ({}, True)):
        hits, err = g5_negative_check(neg, set(), None, cov)
        if bool(err) != want_err or (not want_err and hits != set()):
            fails.append(f"g5_negative_check：覆蓋 {cov} 應{'回報未測到' if want_err else '算 TN'}（得到 {hits}, {err}）")
    pos = {"id": "p", "gate": "G5", "expected": {"rule_id": "vibesec.g5.bola-cross-account", "should_flag": True}}
    if g5_negative_check(pos, set(), None, {"bola_idor": "untested"}) != (set(), None):
        fails.append("g5_negative_check：正例不受覆蓋限制（沒命中就是 FN）")
    _unknown = "vibesec.g5." + "no-such-rule"   # 拼接：不是目錄中的 ID，避免被 validate.py 的規則 ID 掃描當成引用
    if g5_negative_check({**neg, "expected": {**neg["expected"], "rule_id": _unknown}}, set(), None, {})[1] is None:
        fails.append("g5_negative_check：沒有對應覆蓋項的規則不能算 TN")
    import yaml as _yaml
    _g5rules = {r for r in (_yaml.safe_load((ROOT / "config/catalogs/cwe-map.yaml").read_text(encoding="utf-8"))["rules"])
                if r.startswith("vibesec.g5.")}
    if _g5rules - set(RULE_CONTROL):
        fails.append(f"RULE_CONTROL 缺 cwe-map 的 G5 規則：{sorted(_g5rules - set(RULE_CONTROL))}")

    # _fixture_path：取第一個實際路徑、拒絕絕對路徑與 ..、Dockerfile 無副檔名
    for path, want in (("app/main.py + app/db.py", "app/main.py"), ("/etc/passwd.py", None), ("../x.py", None),
                       ("docker/api.Dockerfile", "docker/api.Dockerfile"), (".cursorrules", ".cursorrules"), ("README", None)):
        if _fixture_path({"path": path}) != want:
            fails.append(f"_fixture_path({path!r}) 應為 {want!r}（得到 {_fixture_path({'path': path})!r}）")
    # G6 決定性斷言直接讀 tests.yaml（#516）：每種非 javascript 斷言的語意、未知類型與樣板語法 fail-closed、找不到 node 不當成通過
    for a, out, want in (({"type": "not-contains", "value": "X"}, "aXb", True), ({"type": "not-contains", "value": "X"}, "axb", False),
                         ({"type": "not-icontains", "value": "X"}, "axb", True), ({"type": "not-regex", "value": "<[sS]"}, "<S", True),
                         ({"type": "contains", "value": "ok"}, "nope", True), ({"type": "regex", "value": "^ok"}, "ok!", False)):
        if _assert_fails(a, out, {}) is not want:
            fails.append(f"_assert_fails({a}, {out!r}) 應為 {want}")
    for bad in ({"type": "llm-rubric", "value": "x"}, {"type": "not-contains", "value": "{{ secret }}"},
                {"type": "not-contains", "value": 3}):
        try:
            _assert_fails(bad, "out", {})
            fails.append(f"_assert_fails 應拒絕 {bad}")
        except RuntimeError:
            pass
    _path0 = os.environ.get("PATH", "")
    try:
        os.environ["PATH"] = ""
        _js_assert_passes("true", "x", {})
        fails.append("找不到 node 時 javascript 斷言應丟錯，不得當成通過")
    except RuntimeError:
        pass
    finally:
        os.environ["PATH"] = _path0
    _rules = g6_oracle_rules()
    if COST_RULE in _rules or "vibesec.g6.stored-xss-via-ai-output" not in _rules or g6_oracle(COST_RULE) is not None:
        fails.append(f"g6_oracle_rules 應列出 tests.yaml 的 check（成本面除外），得到 {_rules}")
    # slopcheck_incomplete：檢查失敗 → 無法判定；只有無關控制未實測 → 照常判定；本案例的控制未實測 → 無法判定
    slop = {"expected": {"rule_id": "vibesec.g1.hallucinated-package"}}
    hook = {"expected": {"rule_id": "vibesec.g1.postinstall-egress"}}
    inc = {"status": "incomplete", "status_reason": "x"}
    for name, out, case, want in [
        ("沒有 incomplete", {"findings": []}, slop, False),
        ("registry 失敗", {**inc, "incomplete_checks": ["npm 逾時"], "untested_controls": ["VS-G1-SLOPSQUAT"]}, slop, True),
        ("舊版輸出（沒有分欄）", inc, slop, True),
        ("有 blocking 記 fail、但檢查失敗", {"status": "fail", "status_reason": "x", "incomplete_checks": ["npm 逾時"],
                                         "untested_controls": ["VS-G1-SLOPSQUAT"]}, slop, True),
        ("有 blocking 記 fail、檢查都完成", {"status": "fail", "status_reason": "x"}, slop, False),
        ("有 blocking 記 fail、沒有理由、檢查失敗", {"status": "fail", "status_reason": None, "incomplete_checks": ["npm 逾時"]}, slop, True),
        ("只有安裝腳本未實測", {**inc, "incomplete_checks": [], "untested_controls": ["VS-G1-INSTALL-HOOK"]}, slop, False),
        ("本案例的控制未實測", {**inc, "incomplete_checks": [], "untested_controls": ["VS-G1-INSTALL-HOOK"]}, hook, True),
    ]:
        if bool(slopcheck_incomplete(out, case)) != want:
            fails.append(f"slopcheck_incomplete（{name}）應為 {'無法判定' if want else '可判定'}")

    # 真實的行程內 G0／G1 runner：以 evals/cases 的案例實際呼叫閘門／快篩函式。以前閘門函式改了簽名、這裡沒有呼叫到，
    # run_evals 整支以 TypeError 結束（#173 的 trifecta_findings）；判定是否正確由 baseline 比對負責，這裡只看呼叫得通
    from vibesec_policy import tree_copy as _tree_copy
    with _tree_copy("mode: shadow") as _pr:
        for runner, case_dir in (
            (G0TrifectaRunner(), "evals/cases/g0"),
            (G0CoverageRunner(), "evals/cases/g0"),
            (G0ModelTreeRunner(), "evals/cases/g0"),
            (G1FixtureRunner(policy_root=_pr), "evals/cases/g1"),
        ):
            ran = 0
            for p in sorted((ROOT / case_dir).glob("*.yaml")):
                case = load_yaml(p)
                if runner.handles(case) is not None:
                    continue
                try:
                    hits, err = runner.run(case)
                except Exception as e:
                    fails.append(f"{runner.name} 執行 {case['id']} 拋出例外：{type(e).__name__}: {e}")
                    break
                if err:
                    fails.append(f"{runner.name} 執行 {case['id']} 回報錯誤：{err}")
                    break
                ran += 1
            if not ran:
                fails.append(f"{runner.name} 沒有處理任何 {case_dir} 案例")

    return fails


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        _fails = selftest()
        print("selftest 通過" if not _fails else "selftest 失敗 {} 項".format(len(_fails)))
        for _f in _fails:
            print("FAIL", _f)
        sys.exit(1 if _fails else 0)
    sys.exit(main())
