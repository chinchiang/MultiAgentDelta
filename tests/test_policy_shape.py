"""必要欄位缺漏時，不能載入放寬後的政策。"""
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from vibesec_policy import load_policy, temp_policy_root


class PolicyShapeTest(unittest.TestCase):
    def test_invalid_fields_fail_closed(self):
        with temp_policy_root() as root:
            path = root / "config/policy/blocking-policy.yaml"
            policy = yaml.safe_load(path.read_text())
            for key in ("version", "default_tier", "blocking", "advisory",
                        "incomplete_gate_is_blocking_in_enforce", "tier_overrides"):
                for value in ("missing", None, False, {}):
                    with self.subTest(key=key, value=value):
                        data = dict(policy)
                        if value == "missing":
                            del data[key]
                        else:
                            data[key] = value
                        path.write_text(yaml.safe_dump(data))
                        loaded, reason = load_policy(root)
                        self.assertIsNone(loaded)
                        self.assertTrue(reason)

    def test_explicit_empty_list(self):
        with temp_policy_root() as root:
            path = root / "config/policy/blocking-policy.yaml"
            policy = yaml.safe_load(path.read_text())
            policy["incomplete_gate_is_blocking_in_enforce"] = []
            path.write_text(yaml.safe_dump(policy))
            loaded, reason = load_policy(root)
            self.assertIsNone(reason)
            self.assertEqual(loaded.incomplete_blocking_gates, [])
