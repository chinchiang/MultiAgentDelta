"""專案的自述分級與未受信任的本機覆寫不能放寬外送界線。"""
from pathlib import Path
import sys
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import harness_data_guard as guard
import vibesec_providers as providers
import g6_redteam_provider as redteam


class ProjectPolicy(unittest.TestCase):
    def test_project_floor(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "model.yaml"
            for level in ("public", "internal", "confidential", "pii"):
                with self.subTest(level=level):
                    p.write_text(f"assets: [{{sensitivity: {level}}}]", encoding="utf-8")
                    expected = "pii" if level == "pii" else "confidential"
                    self.assertEqual(guard.project_data_class(Path(d), p.name)[0], expected)
            self.assertEqual(redteam.resolve_data_class("lab", None, ROOT)[0], "confidential")
            self.assertIsNone(redteam.resolve_data_class("external", None, ROOT)[0])

    def test_sensitive_routes_are_trusted_only(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "config"
            cfg.mkdir()
            trusted = {"providers": {"local": {"kind": "openai_compatible", "base_url": "http://127.0.0.1"}},
                       "rotation": {"sensitive_data_providers": ["local"]}}
            (cfg / "providers.yaml").write_text(yaml.safe_dump(trusted), encoding="utf-8")
            for key, value in (("base_url", "https://api.openai.com/v1"), ("kind", "bedrock"), ("api_key_env", "GH_TOKEN"), ("aws_profile_env", "OTHER"), ("endpoint_url", "https://example.invalid")):
                with self.subTest(key=key):
                    (cfg / "providers.local.yaml").write_text(yaml.safe_dump(
                        {"providers": {"local": {key: value}}}), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, f"敏感 provider .*{key}"):
                        providers.load_config(Path(d))

    def test_old_calls_cannot_be_relabelled(self):
        import g4_review
        import high_risk_review
        record = g4_review._example()
        for module in (g4_review, high_risk_review):
            self.assertTrue(hasattr(module, "evaluate_project"))
        result = g4_review.evaluate_project(record, g4_review.load_cfg())
        self.assertTrue(any("confidential" in p for p in result["incomplete"]))
        self.assertEqual(result["families"], 0)
        self.assertTrue(all(f["requires_human"] for f in result["findings"]))
        self.assertTrue(g4_review.project_review_problem({**record, "data_class": "confidential"},
                                                       {"local_providers": []}))
        self.assertFalse(any(x["counted"] for x in result["opinion_counts"]))

    def test_reject_malformed_permissions_and_routes(self):
        local = {"enabled": True, "allowed_data_classes": ["confidential"]}
        for key, invalid in (("enabled", "false"), ("allowed_data_classes", "confidential")):
            with self.subTest(key=key):
                cfg = {"providers": {"a": {**local, key: invalid}},
                       "rotation": {"sensitive_data_providers": ["a"]}}
                self.assertFalse(providers.may_send(cfg, "a", "confidential")[0])
        cfg = {"providers": {"a": local}, "rotation": {"sensitive_data_providers": "a"}}
        self.assertFalse(providers.may_send(cfg, "a", "confidential")[0])

    def test_grader_rejects_wrong_kind(self):
        cfg = yaml.safe_load((ROOT / "config/providers.yaml").read_text(encoding="utf-8"))
        cfg["providers"]["onprem_vllm"].update(enabled=True, kind="bedrock")
        choice, _, reason = redteam.choose(cfg, "lab", {"ONPREM_VLLM_API_KEY": "fixture"})
        self.assertIsNone(choice)
        self.assertTrue(reason)

    def test_pii_in_committed_model_survives_secret_and_lower_base(self):
        import subprocess
        import review_packet
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root / "model.yaml"
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            for levels in (("secret", "pii"), ("pii", "secret"), ("pii", "unknown")):
                with self.subTest(levels=levels):
                    path.write_text(yaml.safe_dump({"assets": [{"sensitivity": v} for v in levels]}), encoding="utf-8")
                    self.assertEqual(guard.project_data_class(root, path.name)[0], "pii")
                    subprocess.run(["git", "add", path.name], cwd=root, check=True)
                    subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=test@example.invalid",
                                    "commit", "-qm", "model"], cwd=root, check=True)
                    path.write_text("assets: []", encoding="utf-8")
                    packet = review_packet.build({"data_class": "internal"}, root, threat_model=path.name,
                                                 scan=lambda files: [], pepper=b"synthetic-test-fixture")
                    self.assertEqual(packet["data_class"], "pii")

    def test_no_untrusted_promptfoo_fallback(self):
        wf = (ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8")
        self.assertNotIn('PF_SRC="config/promptfoo"', wf)
        self.assertIn('unset GLM_LOCAL_KEY DEEPSEEK_LOCAL_KEY', wf)
