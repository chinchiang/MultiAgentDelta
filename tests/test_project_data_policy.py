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
            for key, value in (("base_url", "https://api.openai.com/v1"), ("kind", "bedrock")):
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
