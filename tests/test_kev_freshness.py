"""#546：KEV feed 的新鮮度與比對結果分開判斷。

維護者決定：本次從官方來源（CISA 或 cisagov 官方鏡像）取得的 feed 以取得時間算新鮮，dateReleased 超過 7 天只記警示；
沿用快取、沒有來源紀錄或紀錄對不上這份 feed → 照舊以 dateReleased 判斷（超過 7 天 → incomplete）。
"""
import datetime
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import fetch_kev  # noqa: E402
import g1_kev  # noqa: E402

NOW = datetime.datetime(2026, 12, 19, 12, 0, tzinfo=datetime.timezone.utc)


def iso(days_ago=0.0, hours_ago=0.0):
    return (NOW - datetime.timedelta(days=days_ago, hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def feed(released_days_ago):
    return json.dumps({"dateReleased": iso(released_days_ago),
                       "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}).encode()


def fetched(raw, source="cisa", hours_ago=0.1, **kw):
    return {"status": "fetched", "source": source, "fetched_at": iso(hours_ago=hours_ago),
            "sha256": hashlib.sha256(raw).hexdigest(), **kw}


class Freshness(unittest.TestCase):
    def judge(self, raw, source):
        return g1_kev.freshness(raw, json.loads(raw), source, NOW)

    def test_fresh_fetch_with_stale_cisa_release_is_fresh_with_a_warning(self):
        """以前：CISA 超過 7 天沒更新，剛下載的 feed 也讓 G1 incomplete（enforce 下擋住所有 PR）。"""
        raw = feed(10)
        for src in ("cisa", "cisagov-kev-data-mirror"):
            with self.subTest(src=src):
                rec, problem = self.judge(raw, fetched(raw, src))
                self.assertIsNone(problem)
                self.assertEqual(rec["basis"], "fetched_at")
                self.assertIn("CISA 尚未更新", rec["warning"])

    def test_normal_fetch_has_no_warning(self):
        raw = feed(1)
        rec, problem = self.judge(raw, fetched(raw))
        self.assertEqual((problem, rec["basis"], rec["warning"]), (None, "fetched_at", None))

    def test_everything_else_falls_back_to_date_released(self):
        raw = feed(10)
        cases = {
            "沒有來源紀錄": None,
            "沿用快取": {**fetched(raw), "status": "cached", "source": "cache"},
            "非官方來源": fetched(raw, "somewhere"),
            "雜湊對不上這份 feed": {**fetched(raw), "sha256": "0" * 64},
            "沒有雜湊": {k: v for k, v in fetched(raw).items() if k != "sha256"},
            "取得時間太舊": fetched(raw, hours_ago=fetch_kev.FRESH_FETCH_MAX_AGE_HOURS + 1),
            "取得時間在未來": fetched(raw, hours_ago=-3),
            "取得時間無法解析": {**fetched(raw), "fetched_at": "昨天"},
            "紀錄不是物件": ["fetched"],
        }
        for label, src in cases.items():
            with self.subTest(label):
                rec, problem = self.judge(raw, src)
                self.assertEqual(rec["basis"], "date_released")
                self.assertIn("以 dateReleased 判斷", problem or "")

    def test_date_released_rule_still_passes_recent_feeds(self):
        raw = feed(2)
        self.assertEqual(self.judge(raw, None)[1], None)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.grype = self.d / "grype.json"
        self.grype.write_text(json.dumps({"matches": []}), encoding="utf-8")

    def run_kev(self, raw, source):
        kev = self.d / "kev.json"
        kev.write_bytes(raw)
        summary, _ = g1_kev.run(self.grype, kev, source)
        return summary

    def test_fresh_fetch_of_an_old_release_passes_and_notes_the_warning(self):
        raw = json.dumps({"dateReleased": "2000-01-01T00:00:00Z",
                          "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}).encode()
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        src = {"status": "fetched", "source": "cisa", "fetched_at": now, "sha256": hashlib.sha256(raw).hexdigest()}
        s = self.run_kev(raw, src)
        self.assertEqual(s["status"], "pass", s.get("status_reason"))
        self.assertEqual(s["kev_feed_freshness"]["basis"], "fetched_at")
        self.assertTrue(any("CISA 尚未更新" in n for n in g1_kev.notes(s, [])))

    def test_the_same_feed_without_a_source_record_is_incomplete(self):
        raw = json.dumps({"dateReleased": "2000-01-01T00:00:00Z",
                          "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}).encode()
        s = self.run_kev(raw, None)
        self.assertEqual(s["status"], "incomplete")
        self.assertIn("dateReleased", s["status_reason"])

    def test_fetch_records_the_sha256_of_what_it_wrote(self):
        raw = feed(1)
        out = self.d / "kev.json"
        meta = fetch_kev.fetch(out, lambda url: raw)
        self.assertEqual(meta["sha256"], hashlib.sha256(out.read_bytes()).hexdigest())
        self.assertEqual(meta["source"], "cisa")

    def test_all_sources_failing_is_still_incomplete(self):
        def boom(url):
            raise OSError("down")
        meta = fetch_kev.fetch(self.d / "none.json", boom)
        self.assertEqual(meta["status"], "incomplete")
        s, _ = g1_kev.run(self.grype, self.d / "none.json", meta)
        self.assertEqual(s["status"], "incomplete")


if __name__ == "__main__":
    unittest.main()
