"""vibesec-harness SKILL.md 與 config/providers.yaml 的一致性（#526）。

審查包含 gitleaks 命中時資料分級至少是 confidential（#489），只有地端 provider 能收。
SKILL.md 步驟 0 的環境變數檢查若沒列這些 provider 的憑證，harness 不會去試它們，直接判成只有一個 family。
只讀兩個受驗樹的檔案，不連網、不讀任何金鑰值。
"""
import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKILL = ROOT / ".claude" / "skills" / "vibesec-harness" / "SKILL.md"
PROVIDERS = ROOT / "config" / "providers.yaml"
# 步驟 0 逐一印出環境變數是否設定的那一行：for v in A B C; do ...
ENV_LOOP = re.compile(r"^for v in ([A-Z0-9_ ]+); do", re.M)


def step0_env_vars() -> set[str]:
    loops = ENV_LOOP.findall(SKILL.read_text(encoding="utf-8"))
    if len(loops) != 1:
        raise AssertionError(f"SKILL.md 步驟 0 應該恰好有一行 `for v in …; do` 的環境變數檢查，實際 {len(loops)} 行")
    return set(loops[0].split())


def confidential_providers() -> dict[str, str]:
    """能收 confidential 的 provider → 它的 api_key_env：allowed_data_classes 含 confidential、且列在
    rotation.sensitive_data_providers。不看 enabled：內網 provider 在 providers.yaml 預設停用，由不入版控的
    config/providers.local.yaml 啟用（#537），harness 仍要檢查它們的憑證。"""
    cfg = yaml.safe_load(PROVIDERS.read_text(encoding="utf-8"))
    sensitive = set((cfg.get("rotation") or {}).get("sensitive_data_providers") or [])
    return {name: p.get("api_key_env") for name, p in (cfg.get("providers") or {}).items()
            if name in sensitive and "confidential" in (p.get("allowed_data_classes") or [])}


class Step0CoversConfidentialProviders(unittest.TestCase):
    def test_every_sensitive_provider_has_its_credential_checked(self):
        providers = confidential_providers()
        self.assertEqual(sorted(providers), ["intranet-deepseek", "intranet-glm", "lmstudio-local", "onprem_vllm"])   # 前提：清單沒有變少
        checked = step0_env_vars()
        missing = {name: env for name, env in providers.items() if not env or env not in checked}
        self.assertEqual(missing, {}, "SKILL.md 步驟 0 沒有檢查這些能收 confidential 的 provider 的憑證")

    def test_second_family_paragraph_names_the_same_credentials(self):
        # 步驟 2.6（family 門檻）列出第二 family 可用的金鑰；能收 confidential 的也要在，harness 才知道含祕密的審查包送哪裡
        text = SKILL.read_text(encoding="utf-8")
        start = text.find("**family 門檻**")
        self.assertNotEqual(start, -1, "SKILL.md 找不到「family 門檻」那一條")
        end = text.find("\n7. ", start)   # 這一條到下一個編號項目為止（換行改寫也不影響）
        item = text[start:] if end == -1 else text[start:end]
        missing = sorted(env for env in confidential_providers().values() if f"`{env}`" not in item)
        self.assertEqual(missing, [], "「family 門檻」那一段沒有列出能收 confidential 的 provider 的金鑰")

    def test_step0_runs_orchestrator_data_guard(self):
        """步驟 0 必須先執行 scripts/harness_data_guard.py 檢查主 agent 資料分級，不符時拒跑記 incomplete（#542）。"""
        text = SKILL.read_text(encoding="utf-8")
        step0 = text[text.find("## 步驟 0"):text.find("## 步驟 1")]
        self.assertIn("scripts/harness_data_guard.py", step0)
        self.assertIn("--orchestrator-provider", step0)
        self.assertIn("incomplete", step0)
        # 必須在 cat vibesec.yaml 之前執行（不先讀受驗樹）
        self.assertLess(step0.find("scripts/harness_data_guard.py"), step0.find("cat vibesec.yaml"))


if __name__ == "__main__":
    unittest.main()
