"""review_packet 的純函式：行號、引用檔案、遮罩與指紋（#332）。"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import review_packet as rp  # noqa: E402

PEPPER = b"unit-test-pepper"
SECRET = "A1b2" + "C3d4" * 5 + "Z9y8"


class Numbered(unittest.TestCase):
    def test_all_lines(self):
        self.assertEqual(rp.numbered("a\nb"), "    1| a\n    2| b")

    def test_ranges_mark_skipped_lines_and_clamp(self):
        got = rp.numbered("a\nb\nc\nd", [(2, 2), (4, 99)])
        self.assertEqual(got.split("\n"), ["  ...| （略過）", "    2| b", "  ...| （略過）", "    4| d"])


class ReferencedFiles(unittest.TestCase):
    def test_only_tracked_and_directory_may_be_omitted(self):
        got = rp.referenced_files("見 api.py:12 與 missing.py:3", ["app/api.py", "app/other.py", "notapi.py"])
        self.assertEqual(got, ["app/api.py"])


class Mask(unittest.TestCase):
    def test_secret_is_replaced_and_fingerprinted(self):
        out = rp.mask(f"key={SECRET};", [SECRET], PEPPER)
        self.assertNotIn(SECRET, out)
        self.assertIn(f"hmac-sha256:{rp.fingerprint(SECRET, PEPPER)}", out)

    def test_short_secret_shows_nothing(self):
        out = rp.mask("pw=abcd1234", ["abcd1234"], PEPPER)
        self.assertNotIn("abcd", out)
        self.assertNotIn("1234|", out)
        self.assertTrue(out.startswith("pw=…[masked"), out)

    def test_nested_values_and_keys(self):
        value = {SECRET: [f"x {SECRET}", 1, None]}
        self.assertEqual(rp.residual_hits(value, [SECRET]), [SECRET])
        self.assertEqual(rp.residual_hits(rp.mask_obj(value, [SECRET], PEPPER), [SECRET]), [])

    def test_secret_only_in_key_is_found(self):
        self.assertEqual(rp.residual_hits({SECRET: 1}, [SECRET]), [SECRET])

    def test_fingerprint_depends_on_pepper(self):
        self.assertNotEqual(rp.fingerprint(SECRET, PEPPER), rp.fingerprint(SECRET, b"other"))


if __name__ == "__main__":
    unittest.main()
