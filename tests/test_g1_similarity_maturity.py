"""#553：名稱相似度對知名合法套件（preact～react、nuxt～next、boto～boto3、tomlkit～tomli、pipx～pip）給 blocking 誤報。

維護者決定：相似度命中時，若同一次執行的 registry 資料顯示套件已成熟（首次發布滿一年；npm 上週下載 ≥ 10,000，
PyPI 沒有下載量、改看至少 10 個版本），降為 advisory 的 typosquat 疑慮；查不到或資料不完整維持 blocking（fail closed）。
同形字／分隔符與黑名單的命中不降級；不以擴充 allowlist 代替。
"""
import pathlib
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import g1_registry as gr  # noqa: E402
import g1_screen as gs  # noqa: E402
from fakes import FakeGit  # noqa: E402
from vibesec_policy import Policy  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIVE = (("npm", "preact"), ("npm", "nuxt"), ("pypi", "boto"), ("pypi", "tomlkit"), ("pypi", "pipx"))


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def facts(eco, name, ver="1.0.0", *, first_days=3000, downloads=500_000, releases=40):
    return gr.Found(gr.Facts(eco, name, ver, ago(first_days), {} if eco == "npm" else None,
                             downloads if eco == "npm" else None, ago(first_days), releases))


class Base(unittest.TestCase):
    def env(self, table=None):
        return gs.build_env(Policy(ROOT, project_root=None), git=FakeGit(), registry=gr.FakeRegistry(table or {}))

    def sim(self, env, eco, name, ver="1.0.0", good=None):
        popular = {good} if good else gs.load_popular(env, f"popular-{eco}.txt")
        return gs.similarity_check(env, name, eco, popular, {}, gs.cfg(env), True, ver=ver, mature=gs.maturity)


class ReportedFalsePositives(Base):
    def test_the_five_names_are_still_blocking_without_registry_data(self):
        """registry 查不到（離線、失敗）→ 不知道是否成熟，維持 blocking。"""
        env = self.env()
        for eco, name in FIVE:
            with self.subTest(name=name):
                f = self.sim(env, eco, name)
                self.assertIsNotNone(f, "這五個名稱都與熱門清單相似（issue 的重現條件）")
                self.assertEqual(f["policy_tier"], "blocking")

    def test_mature_packages_are_advisory_and_say_why(self):
        env = self.env({(eco, name, "1.0.0"): facts(eco, name) for eco, name in FIVE})
        for eco, name in FIVE:
            with self.subTest(name=name):
                f = self.sim(env, eco, name)
                self.assertEqual((f["rule_id"], f["policy_tier"], f["check"]),
                                 ("vibesec.g1.hallucinated-package", "advisory", "similarity"))
                self.assertIn("已成熟", f["reason"])
                self.assertIn("需人工確認", f["reason"])

    def test_a_real_typosquat_stays_blocking(self):
        """reqeusts：剛發布、版本少 → 不成熟。"""
        env = self.env({("pypi", "reqeusts", "1.0.0"): facts("pypi", "reqeusts", first_days=20, releases=1)})
        self.assertEqual(self.sim(env, "pypi", "reqeusts")["policy_tier"], "blocking")


class Thresholds(Base):
    def tier(self, eco, name, good, **kw):
        env = self.env({(eco, name, "1.0.0"): facts(eco, name, **kw)})
        return self.sim(env, eco, name, good=good)["policy_tier"]

    def test_npm_boundaries(self):
        self.assertEqual(self.tier("npm", "preact", "react", downloads=gs.MATURE_NPM_WEEKLY_DOWNLOADS), "advisory")
        self.assertEqual(self.tier("npm", "preact", "react", downloads=gs.MATURE_NPM_WEEKLY_DOWNLOADS - 1), "blocking")
        self.assertEqual(self.tier("npm", "preact", "react", first_days=gs.MATURE_MIN_AGE_DAYS), "advisory")
        self.assertEqual(self.tier("npm", "preact", "react", first_days=gs.MATURE_MIN_AGE_DAYS - 2), "blocking")

    def test_pypi_uses_release_count_not_downloads(self):
        self.assertEqual(self.tier("pypi", "boto", "boto3", releases=gs.MATURE_PYPI_MIN_RELEASES), "advisory")
        self.assertEqual(self.tier("pypi", "boto", "boto3", releases=gs.MATURE_PYPI_MIN_RELEASES - 1), "blocking")
        self.assertEqual(self.tier("pypi", "boto", "boto3", first_days=30), "blocking")

    def test_missing_or_odd_history_is_not_mature(self):
        for first, count, dl in ((gr.Unknown("x"), 40, 10 ** 6), (ago(3000), gr.Unknown("x"), None), ("", 40, 10 ** 6)):
            for eco in ("npm", "pypi"):
                with self.subTest(eco=eco, first=first, count=count):
                    f = gr.Found(gr.Facts(eco, "preact", "1.0.0", ago(3000), {}, dl if eco == "npm" else None, first, count))
                    env = self.env({(eco, "preact", "1.0.0"): f})
                    self.assertIsNone(gs.maturity(env, eco, "preact", "1.0.0"))
        env = self.env({("npm", "preact", "1.0.0"): gr.Found(gr.Facts("npm", "preact", "1.0.0", ago(3000), {}, True, ago(3000), 40))})
        self.assertIsNone(gs.maturity(env, "npm", "preact", "1.0.0"), "bool 不是下載量")
        self.assertIsNone(gs.maturity(self.env({("npm", "preact", "1.0.0"): gr.NotFound()}), "npm", "preact", "1.0.0"))

    def test_homoglyph_and_separator_hits_are_not_downgraded(self):
        env = self.env({("npm", "left_pad", "1.0.0"): facts("npm", "left_pad")})
        f = self.sim(env, "npm", "left_pad", good="left-pad")
        self.assertEqual(f["policy_tier"], "blocking")
        self.assertIn("同形字或分隔符", f["reason"])


class EndToEnd(Base):
    def test_requirements_scan_downgrades_and_queries_the_registry_once(self):
        with tempfile.TemporaryDirectory() as d:
            req = pathlib.Path(d) / "requirements.txt"
            req.write_text("boto==2.49.0\nreqeusts==1.0.0\n", encoding="utf-8")
            reg = gr.FakeRegistry({("pypi", "boto", "2.49.0"): facts("pypi", "boto", "2.49.0"),
                                   ("pypi", "reqeusts", "1.0.0"): facts("pypi", "reqeusts", first_days=20, releases=1)})
            env = gs.build_env(Policy(ROOT, project_root=None), git=FakeGit(), registry=reg)
            out = gs.screen(gs.Request(manifests=(str(req),)), env)
            tiers = {f["package"]: f["policy_tier"] for f in out.findings if f["rule_id"] == "vibesec.g1.hallucinated-package"}
            self.assertEqual(tiers, {"boto": "advisory", "reqeusts": "blocking"})
            self.assertEqual(sorted(reg.calls), [("pypi", "boto", "2.49.0"), ("pypi", "reqeusts", "1.0.0")],
                             "成熟度判斷沿用套件檢查的同一次查詢")


if __name__ == "__main__":
    unittest.main()
