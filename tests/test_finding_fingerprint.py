"""發現穩定指紋（fingerprint）與跨 commit 裁決沿用／SLA 繼承測試（#540）。"""
import datetime
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports  # noqa: E402
import gate_result  # noqa: E402
import ruling  # noqa: E402


class TestFindingFingerprint(unittest.TestCase):
    def _base_finding_kwargs(self, path="app/orders.py", start_line=10, commit="a" * 40,
                             created_at="2026-12-01T00:00:00+00:00", content_root=None):
        return dict(
            gate="G4",
            rule_id="vibesec.g4.missing-owner-filter",
            title="訂單查詢缺少 owner 過濾",
            evidence_grade="E2",
            policy_tier="blocking",
            sources={"tool": "vibesec-g4-static", "tool_version": "1.0"},
            location={"kind": "code", "path": path, "start_line": start_line, "end_line": start_line, "commit": commit},
            commit=commit,
            created_at=created_at,
            cwe="CWE-639",
            control_id="ASVS5-V8.2",
            severity="high",
            content_root=content_root,
        )

    def test_same_finding_different_commit_and_date_has_same_fingerprint_and_different_id(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "app").mkdir()
            (root / "app/orders.py").write_text("line1\nreturn db.query(Order).get(order_id)\n", encoding="utf-8")
            f1 = gate_result.finding(**self._base_finding_kwargs(start_line=2, commit="a" * 40, created_at="2026-12-01T00:00:00+00:00", content_root=root))
            f2 = gate_result.finding(**self._base_finding_kwargs(start_line=2, commit="b" * 40, created_at="2026-12-05T00:00:00+00:00", content_root=root))
            self.assertNotEqual(f1["id"], f2["id"])
            self.assertRegex(f1["fingerprint"], r"^fp:[0-9a-f]{16}$")
            self.assertEqual(f1["fingerprint"], f2["fingerprint"])

    def test_line_shift_keeps_fingerprint_content_change_alters_fingerprint(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "app").mkdir()
            p = root / "app/orders.py"
            p.write_text("def get_order(order_id):\n    return db.query(Order).get(order_id)\n", encoding="utf-8")
            f1 = gate_result.finding(**self._base_finding_kwargs(start_line=2, content_root=root))

            # 上方插入註解使行號移動（2 → 5），但目標行內容不變 → 指紋相同
            p.write_text("# comment 1\n# comment 2\n# comment 3\ndef get_order(order_id):\n    return db.query(Order).get(order_id)\n", encoding="utf-8")
            f_shifted = gate_result.finding(**self._base_finding_kwargs(start_line=5, commit="b" * 40, content_root=root))
            self.assertEqual(f1["fingerprint"], f_shifted["fingerprint"])

            # 目標行內容改變 → 指紋不同
            p.write_text("# comment 1\n# comment 2\n# comment 3\ndef get_order(order_id):\n    return db.query(Order).filter_by(id=order_id, user_id=uid).first()\n", encoding="utf-8")
            f_changed = gate_result.finding(**self._base_finding_kwargs(start_line=5, commit="c" * 40, content_root=root))
            self.assertNotEqual(f1["fingerprint"], f_changed["fingerprint"])

    def test_ruling_cross_commit_reuse_and_fail_closed_on_change_or_expiry(self):
        finding, base_ruling = ruling._synthetic()
        fp = "fp:0123456789abcdef"
        finding["fingerprint"] = fp
        finding["location"] = {"kind": "code", "path": "app/orders.py", "start_line": 12, "commit": "b" * 40}
        base_ruling["fingerprint"] = fp
        base_ruling["commit"] = "a" * 40
        base_ruling["decided_at"] = "2026-12-01T00:00:00Z"

        # 30 天內且指紋一致 → 跨 commit 允許沿用
        now_ok = datetime.datetime(2026, 12, 20, 0, 0, tzinfo=datetime.timezone.utc)
        self.assertEqual(ruling.check(base_ruling, finding, now=now_ok), [])

        # 內容改變（指紋不符）→ fail-closed 拒絕
        changed = dict(finding, fingerprint="fp:fedcba9876543210")
        errs_changed = ruling.check(base_ruling, changed, now=now_ok)
        self.assertTrue(any("fingerprint" in e for e in errs_changed), errs_changed)

        # 超過 30 天 → fail-closed 拒絕
        now_expired = datetime.datetime(2027, 1, 5, 0, 0, tzinfo=datetime.timezone.utc)
        errs_exp = ruling.check(base_ruling, finding, now=now_expired)
        self.assertTrue(any("30 天" in e for e in errs_exp), errs_exp)

    def test_inherit_first_seen_preserves_sla_due_date(self):
        from vibesec_policy import load_policy
        pol, err = load_policy(ROOT)
        self.assertIsNone(err)
        ctx = build_reports.context(pol, project_root=ROOT, scope="full")
        f_prev = gate_result.finding(**self._base_finding_kwargs(created_at="2026-12-01T00:00:00+00:00", commit="a" * 40))
        f_curr = gate_result.finding(**self._base_finding_kwargs(created_at="2026-12-10T00:00:00+00:00", commit="b" * 40))
        self.assertEqual(f_prev["fingerprint"], f_curr["fingerprint"])
        build_reports.inherit_first_seen([f_curr], {"findings": [f_prev]})
        self.assertEqual(f_curr["first_seen_at"], "2026-12-01T00:00:00+00:00")
        build_reports.assign_priority([f_curr], None, ctx)
        # P1 SLA = 7 天 → 從 first_seen_at (2026-12-01) 起算為 2026-12-08，而非 2026-12-17
        self.assertEqual(f_curr["priority"], "P1")
        self.assertEqual(f_curr["due_date"], "2026-12-08")


if __name__ == "__main__":
    unittest.main()
