"""人工裁決的時間與證據品質（#586）。

以前：defer 的 next_review_by 只有 ruling.py 自己讀，`next_review_by: 2020-01-01` 的 defer 永久有效；
`decided_at: 2099-…` 被接受；`{kind: human_note}` 可以單獨當成 confirm → E3 或 refute 的硬證據。
「現在」一律由測試注入（now=…），不依賴真實時鐘；預期值寫成字面值。
"""
import contextlib
import copy
import datetime
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review  # noqa: E402
import ruling  # noqa: E402

UTC = datetime.timezone.utc
NOW = datetime.datetime(2031, 5, 20, 3, 0, 0, tzinfo=UTC)   # 刻意不是真實的今天：測試不得靠真實時鐘過關


def confirm():
    finding, r = ruling._synthetic()
    return finding, acknowledge_dissent(finding, r)


def defer(next_review_by):
    finding, r = ruling._synthetic()
    r.update(decision="defer", basis="insufficient_evidence", next_review_by=next_review_by, evidence_refs=[])
    return finding, acknowledge_dissent(finding, r)


def acknowledge_dissent(finding, r):
    """裁決回應每個與它不同的最後一輪意見（#500：由 ruling.dissent_of 推導，不看 minority 標記）。"""
    r["minority_acknowledged"] = [{"role": role, "provider": prov, "response": "rejected", "comment": "測試：已讀並回應"}
                                  for role, prov in ruling.dissent_of(finding, r["decision"])]
    return r


class DecidedAt(unittest.TestCase):
    def check(self, decided_at, now=NOW):
        finding, r = confirm()
        r["decided_at"] = decided_at
        return ruling.check(r, finding, now=now)

    def test_past_is_accepted(self):
        self.assertEqual(self.check("2026-10-03T09:30:00Z"), [])

    def test_future_is_rejected(self):
        for value in ("2099-01-01T00:00:00Z", "2031-05-20T03:00:01Z", "2031-05-20T11:30:00+08:00"):
            with self.subTest(decided_at=value):
                self.assertTrue(any("decided_at" in e and "未來" in e for e in self.check(value)), self.check(value))

    def test_now_and_other_offsets_are_compared_as_instants(self):
        for value in ("2031-05-20T03:00:00Z", "2031-05-20T10:59:00+08:00", "2031-05-19T22:00:00-05:00"):
            with self.subTest(decided_at=value):
                self.assertEqual(self.check(value), [])

    def test_without_an_offset_it_is_read_as_utc(self):
        self.assertEqual(self.check("2031-05-20T02:59:59"), [])
        self.assertTrue(any("未來" in e for e in self.check("2031-05-20T03:00:01")))

    def test_default_clock_is_utcnow_and_can_be_replaced(self):
        """沒有傳 now 時讀 ruling._utcnow()；把它換成 2020 年，2026 年的範例裁決就在未來。"""
        finding, r = confirm()
        with mock.patch.object(ruling, "_utcnow", return_value=datetime.datetime(2020, 1, 1, tzinfo=UTC)):
            self.assertTrue(any("未來" in e for e in ruling.check(r, finding)))
        with mock.patch.object(ruling, "_utcnow", return_value=NOW):
            self.assertEqual(ruling.check(r, finding), [])


class DeferExpiry(unittest.TestCase):
    def test_review_date_in_the_past_is_expired(self):
        for day in ("2020-01-01", "2031-05-19"):
            with self.subTest(next_review_by=day):
                _, r = defer(day)
                why = ruling.defer_expired(r, now=NOW)
                self.assertIsNotNone(why)
                self.assertIn(day, why)

    def test_review_date_today_or_later_is_not_expired(self):
        for day in ("2031-05-20", "2031-05-21", "2099-01-01"):
            with self.subTest(next_review_by=day):
                self.assertIsNone(ruling.defer_expired(defer(day)[1], now=NOW))

    def test_only_defer_expires(self):
        _, r = confirm()
        self.assertIsNone(ruling.defer_expired(r, now=NOW))

    def test_defer_without_a_readable_date_is_treated_as_expired(self):
        for value in (None, "", "soon", 20270101):
            with self.subTest(next_review_by=value):
                self.assertIsNotNone(ruling.defer_expired(defer(value)[1], now=NOW))

    def test_default_clock_is_utcnow(self):
        _, r = defer("2031-05-19")
        with mock.patch.object(ruling, "_utcnow", return_value=datetime.datetime(2031, 5, 1, tzinfo=UTC)):
            self.assertIsNone(ruling.defer_expired(r))
        with mock.patch.object(ruling, "_utcnow", return_value=NOW):
            self.assertIsNotNone(ruling.defer_expired(r))

    def run_cli(self, cmd, r, finding, now):
        with tempfile.TemporaryDirectory() as d:
            fp = pathlib.Path(d, "findings.json")
            fp.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
            rp = pathlib.Path(d, "r.yaml")
            rp.write_text(yaml.safe_dump(r, allow_unicode=True), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(ruling, "_utcnow", return_value=now):
                rc = ruling.main([cmd, str(rp), "--findings", str(fp)])
            return rc, out.getvalue() + err.getvalue(), json.loads(fp.read_text(encoding="utf-8"))["findings"][0]

    def test_cli_rejects_an_expired_defer_and_does_not_apply_it(self):
        finding, r = defer("2031-05-19")
        for cmd in ("check", "apply"):
            with self.subTest(cmd=cmd):
                rc, text, after = self.run_cli(cmd, r, finding, NOW)
                self.assertEqual(rc, 1)
                self.assertIn("已過期", text)
                self.assertEqual(after, finding, "過期的 defer 不得寫回 findings.json")

    def test_cli_accepts_a_defer_that_is_still_open(self):
        finding, r = defer("2031-05-19")
        rc, text, after = self.run_cli("apply", r, finding, datetime.datetime(2031, 5, 1, tzinfo=UTC))
        self.assertEqual(rc, 0, text)
        self.assertEqual((after["validation_status"], after["review"]["requires_human"]), ("pending", True))


class HumanNoteIsNotHardEvidence(unittest.TestCase):
    NOTE = [{"kind": "human_note", "ref": "x"}]
    HARD = [{"kind": "http_exchange", "ref": "reports/raw/G5/api-probes/bola-1001.json"}]

    def check(self, **fields):
        finding, r = confirm()
        r.update(fields)
        return ruling.check(acknowledge_dissent(finding, r), finding, now=NOW)

    def test_confirm_on_a_human_note_alone_is_rejected(self):
        errs = self.check(evidence_refs=self.NOTE)
        self.assertTrue(any("human_note" in e for e in errs), errs)

    def test_refute_by_review_on_a_human_note_alone_is_rejected(self):
        for basis in ("reproduced", "manual_review"):
            with self.subTest(basis=basis):
                errs = self.check(decision="refute", basis=basis, evidence_refs=self.NOTE)
                self.assertTrue(any("human_note" in e for e in errs), errs)

    def test_human_note_next_to_hard_evidence_is_fine(self):
        self.assertEqual(self.check(evidence_refs=self.NOTE + self.HARD), [])
        self.assertEqual(self.check(decision="refute", basis="manual_review", evidence_refs=self.HARD + self.NOTE), [])

    def test_every_other_kind_still_counts(self):
        for kind in ("tool_output", "http_exchange", "code_excerpt", "trace", "advisory"):
            with self.subTest(kind=kind):
                self.assertEqual(self.check(evidence_refs=[{"kind": kind, "ref": "x"}]), [])


class G4ReviewReadsTheRuling(unittest.TestCase):
    """g4_review 讀裁決的地方：過期的 defer 不讓紀錄作廢（發現照計），但要寫明已過期、仍交人工；未來的 decided_at 是違規。"""

    def setUp(self):
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()
        self.record = g4_review._example()
        f = self.record["findings"][0]
        self.fid = f["id"]
        f["ruling_ref"] = f"rulings/{self.fid}.yaml"

    def evaluate(self, now=NOW, **fields):
        r = g4_review._example_ruling(self.fid, self.record["findings"][0]["rule_id"], self.record["commit"])
        r.update(fields)
        acknowledge_dissent({"review": {"opinions": self.record["findings"][0]["opinions"]}}, r)
        rec2, calls = g4_review._make_stub_calls(self.record)
        return g4_review.evaluate(rec2, self.cfg, self.controls, None, ruling_loader=lambda ref: r, now=now,
                                  call_records=calls, verify_call=lambda d, s: (True, "test"))

    def gate(self, ev):
        return g4_review.derive_gate(g4_review._static(), self.record, ev, None, "reviews/g4/x.yaml")[0]

    DEFER = {"decision": "defer", "basis": "insufficient_evidence", "evidence_refs": []}

    def test_expired_defer_goes_back_to_requires_human_with_the_reason(self):
        ev = self.evaluate(next_review_by="2020-01-01", **self.DEFER)
        self.assertEqual(ev["errors"], [], "過期的 defer 不是紀錄違規：紀錄作廢會讓待裁決的 blocking 發現從計數消失")
        f = ev["findings"][0]
        self.assertEqual((f["validation_status"], f["requires_human"]), ("pending", True))
        self.assertIn("2020-01-01", f["ruling_expired"] or "")
        gate = self.gate(ev)
        self.assertEqual(gate["status"], "pending")
        self.assertEqual(gate["findings_count"]["blocking"], 1)
        self.assertIn("已過期", gate["status_reason"])
        self.assertIn(self.fid, gate["status_reason"])

    def test_open_defer_is_not_reported_as_expired(self):
        ev = self.evaluate(next_review_by="2031-05-20", **self.DEFER)
        self.assertEqual(ev["errors"], [])
        self.assertIsNone(ev["findings"][0]["ruling_expired"])
        self.assertIs(ev["findings"][0]["requires_human"], True)
        self.assertNotIn("已過期", self.gate(ev)["status_reason"])

    def test_confirm_has_no_expiry(self):
        ev = self.evaluate()
        self.assertEqual(ev["errors"], [])
        self.assertIsNone(ev["findings"][0]["ruling_expired"])

    def test_future_decided_at_makes_the_ruling_invalid(self):
        ev = self.evaluate(decided_at="2099-01-01T00:00:00Z", decision="refute", basis="manual_review")
        self.assertTrue(any("未來" in e for e in ev["errors"]), ev["errors"])
        self.assertNotEqual(ev["findings"][0]["validation_status"], "refuted")

    def test_decided_at_is_compared_with_the_injected_now(self):
        fields = dict(decided_at="2030-01-01T00:00:00Z", decision="refute", basis="manual_review")
        self.assertEqual(self.evaluate(**fields)["errors"], [])
        early = self.evaluate(now=datetime.datetime(2029, 12, 31, tzinfo=UTC), **fields)
        self.assertTrue(any("未來" in e for e in early["errors"]), early["errors"])

    def test_refute_on_a_human_note_alone_does_not_refute(self):
        ev = self.evaluate(decision="refute", basis="manual_review", evidence_refs=[{"kind": "human_note", "ref": "x"}])
        self.assertTrue(any("human_note" in e for e in ev["errors"]), ev["errors"])
        self.assertNotEqual(ev["findings"][0]["validation_status"], "refuted")

    def test_default_clock_comes_from_ruling_utcnow(self):
        with mock.patch.object(ruling, "_utcnow", return_value=datetime.datetime(2020, 1, 1, tzinfo=UTC)):
            ev = self.evaluate(now=None)
        self.assertTrue(any("未來" in e for e in ev["errors"]), ev["errors"])


if __name__ == "__main__":
    unittest.main()
