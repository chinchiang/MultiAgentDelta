"""catalogs 的上游資訊與核對期限（#391）。「今天」一律注入，不依賴實際日期。"""
import datetime
import pathlib
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import catalog_freshness as cf  # noqa: E402

CATALOGS = ROOT / "config/catalogs"


class Freshness(unittest.TestCase):
    def test_selftest(self):
        self.assertEqual(cf.selftest(), [])

    def test_thresholds(self):
        self.assertEqual(cf.MAX_AGE_DAYS, {"cve-references.yaml": 90, "cwe-map.yaml": 180, "asvs-5.0-controls.yaml": 365,
                                           "llm-top10-2025.yaml": 365, "maestro-layers.yaml": 365,
                                           "review-domains.yaml": 365})

    def test_repo_catalogs(self):
        dates = [cf.parse_date(yaml.safe_load(p.read_text(encoding="utf-8"))["upstream"]["reviewed"])
                 for p in CATALOGS.glob("*.yaml")]
        latest = max((d for d in dates if d), default=datetime.date.min)
        self.assertEqual(cf.check(CATALOGS, latest), ([], []))

    def test_unknown_version_or_url_is_explained(self):
        for p in CATALOGS.glob("*.yaml"):
            up = yaml.safe_load(p.read_text(encoding="utf-8"))["upstream"]
            self.assertIn("version", up, p.name)
            self.assertIn("url", up, p.name)
            if up["version"] is None or up["url"] is None:
                self.assertTrue(up.get("notes"), p.name)

    def test_old_fields_are_gone(self):
        for p in CATALOGS.glob("*.yaml"):
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
            self.assertEqual(sorted({"updated", "verified_at", "cwe_source", "source"} & set(data)), [], p.name)


if __name__ == "__main__":
    unittest.main()
