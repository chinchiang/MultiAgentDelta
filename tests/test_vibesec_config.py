"""vibesec.yaml 的鍵登記（#385、ADR 0006）：以 repo 真正的 schema 與設定檔檢查，並在副本上做突變。"""
import copy, json, pathlib, sys, tempfile, unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import vibesec_config as vc  # noqa: E402

SCHEMA = json.loads((ROOT / "schemas/vibesec.schema.json").read_text(encoding="utf-8"))
CFG = yaml.safe_load((ROOT / "vibesec.yaml").read_text(encoding="utf-8"))


def node(schema, dotted):
    n = schema
    for k in dotted.split("."):
        n = n["properties"][k]
    return n


class RealConfig(unittest.TestCase):
    def check(self, cfg=CFG, schema=SCHEMA, trusted=None, root=ROOT):
        return vc.check(cfg, schema, root, trusted)

    def assertReports(self, needle, **kw):
        errors, _ = self.check(**kw)
        self.assertTrue(any(needle in e for e in errors), f"應報錯（含「{needle}」），實際：{errors}")

    def test_current_config_passes_with_pending_warning_only(self):
        errors, warns = self.check()
        self.assertEqual(errors, [])
        self.assertEqual(len(warns), 1)
        self.assertIn("#331：還有", warns[0])

    def test_every_leaf_has_exactly_one_marker(self):
        for path, n, _ in vc._leaves(SCHEMA):
            self.assertEqual(sum(m in n for m in vc.MARKERS), 1, ".".join(path))

    def test_pinned_rule_keys(self):
        pinned = {".".join(p): v for p, v in vc.pinned(SCHEMA).items()}
        for key, want in {"scoring.combine_scores": False, "review.majority_vote": False,
                          "review.round1_independent": True, "review.keep_minority_opinions": True,
                          "review.ids_from_catalogs_only": True, "scoring.cvss_version": "4.0"}.items():
            self.assertEqual(pinned.get(key), want, key)

    def test_unregistered_key(self):
        c = copy.deepcopy(CFG); c["gates"]["g1_supply_chain"]["new_threshold"] = 1
        self.assertReports("new_threshold", cfg=c)

    def test_combine_scores_true(self):
        c = copy.deepcopy(CFG); c["scoring"]["combine_scores"] = True
        self.assertReports("規則 4", cfg=c)

    def test_majority_vote_deleted(self):
        c = copy.deepcopy(CFG); del c["review"]["majority_vote"]
        self.assertReports("鎖定值被刪除", cfg=c)

    def test_pinned_bool_not_equal_to_int(self):
        c = copy.deepcopy(CFG); c["review"]["majority_vote"] = 0
        self.assertReports("majority_vote：鎖定值是 0", cfg=c)

    def test_cooldown_days_as_string(self):
        c = copy.deepcopy(CFG); c["gates"]["g1_supply_chain"]["cooldown_days"] = "14"
        self.assertReports("cooldown_days", cfg=c)

    def test_reader_missing(self):
        s = copy.deepcopy(SCHEMA); node(s, "gates.g1_supply_chain.cooldown_days")["x-vibesec-readers"] = ["scripts/nope.py"]
        self.assertReports("不存在", schema=s)

    def test_reader_without_key_name(self):
        s = copy.deepcopy(SCHEMA); node(s, "gates.g1_supply_chain.cooldown_days")["x-vibesec-readers"] = ["scripts/g2_secrets.py"]
        self.assertReports("不含鍵名", schema=s)

    def test_two_markers(self):
        s = copy.deepcopy(SCHEMA); node(s, "gates.g1_supply_chain.cooldown_days")["x-vibesec-pending"] = "#1"
        self.assertReports("恰好有一種", schema=s)

    def test_leaf_without_marker(self):
        s = copy.deepcopy(SCHEMA); node(s, "gates.g1_supply_chain.cooldown_days").pop("x-vibesec-readers")
        self.assertReports("恰好有一種", schema=s)

    def test_pinned_key_not_required(self):
        s = copy.deepcopy(SCHEMA); node(s, "review")["required"].remove("majority_vote")
        self.assertReports("鎖定值必須列在 required", schema=s)

    def test_new_pending_key(self):
        s = copy.deepcopy(SCHEMA)
        node(s, "gates.g1_supply_chain")["properties"]["new_threshold"] = {"type": "integer", "x-vibesec-pending": "#1"}
        self.assertReports("只減不增", schema=s)

    def test_pending_key_listed_as_required(self):
        s = copy.deepcopy(SCHEMA); s["required"] = list(s["required"]) + ["project"]
        node(s, "project").setdefault("required", []).append("name")
        self.assertReports("不得列在 required", schema=s)

    def test_project_tree_cannot_unpin_trusted_pinned(self):
        s = copy.deepcopy(SCHEMA); n = node(s, "scoring.combine_scores")
        n.pop("x-vibesec-pinned"); n.pop("x-vibesec-rule"); n["x-vibesec-readers"] = ["scripts/validate.py"]
        c = copy.deepcopy(CFG); c["scoring"]["combine_scores"] = True
        self.assertReports("受信任樹", cfg=c, schema=s, trusted=SCHEMA)

    def test_reader_file_read_from_project_root(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertReports("不存在", root=pathlib.Path(td))


if __name__ == "__main__":
    unittest.main()
