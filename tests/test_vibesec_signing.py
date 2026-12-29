"""審查呼叫紀錄簽章模組測試（#321，scripts/vibesec_signing.py）。"""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import vibesec_signing as vs  # noqa: E402


class SigningModuleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.D = pathlib.Path(self._tmp.name)
        self.k1 = self.D / "k1"
        self.k2 = self.D / "k2"
        for k in (self.k1, self.k2):
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(k), "-q"], check=True, timeout=30)
            k.chmod(0o600)
        pub1 = pathlib.Path(str(self.k1) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
        self.allowed = self.D / "allowed_signers"
        self.allowed.write_text(f'reviewer1 namespaces="{vs.NAMESPACE}" {" ".join(pub1)}\n', encoding="utf-8")

    def test_sign_and_verify_roundtrip(self):
        data = vs.canonical_bytes({"provider": "openai-cloud", "round": 1, "verdict": "confirm"})
        sig = vs.sign(data, self.k1)
        ok, who = vs.verify(data, sig, self.allowed)
        self.assertTrue(ok)
        self.assertEqual(who, "reviewer1")

    def test_tampered_byte_fails_verification(self):
        data = vs.canonical_bytes({"a": 1})
        sig = vs.sign(data, self.k1)
        ok, _ = vs.verify(data.replace(b"1", b"2"), sig, self.allowed)
        self.assertFalse(ok)

    def test_untrusted_key_fails_verification(self):
        data = vs.canonical_bytes({"a": 1})
        sig = vs.sign(data, self.k2)
        ok, why = vs.verify(data, sig, self.allowed)
        self.assertFalse(ok)
        self.assertIn("allowed_signers", why)

    def test_wrong_namespace_fails_verification(self):
        data = vs.canonical_bytes({"a": 1})
        sig = vs.sign(data, self.k1, namespace="wrong-ns")
        ok, _ = vs.verify(data, sig, self.allowed)
        self.assertFalse(ok)

    def test_empty_allowed_signers_reports_no_trusted_key(self):
        empty = self.D / "empty"
        empty.write_text("# no keys yet\n", encoding="utf-8")
        data = vs.canonical_bytes({"a": 1})
        sig = vs.sign(data, self.k1)
        ok, why = vs.verify(data, sig, empty)
        self.assertFalse(ok)
        self.assertIn("沒有受信任的簽章公鑰", why)

    def test_missing_ssh_keygen_raises_explicit_error(self):
        data = vs.canonical_bytes({"a": 1})
        with self.assertRaises(vs.SshKeygenMissing):
            vs.sign(data, self.k1, ssh_keygen="nonexistent-ssh-keygen-xyz")
        with self.assertRaises(vs.SshKeygenMissing):
            vs.verify(data, "-----BEGIN SSH SIGNATURE-----\n", self.allowed, ssh_keygen="nonexistent-ssh-keygen-xyz")

    def test_find_signing_key_checks_existence_and_permissions(self):
        with self.assertRaises(vs.SigningKeyUnavailable):
            vs.find_signing_key(environ={vs.SIGNING_KEY_ENV: str(self.D / "missing")})
        if os.name == "posix":
            self.k1.chmod(0o644)
            with self.assertRaises(vs.SigningKeyUnavailable):
                vs.find_signing_key(environ={vs.SIGNING_KEY_ENV: str(self.k1)})
            self.k1.chmod(0o600)
        self.assertEqual(vs.find_signing_key(environ={vs.SIGNING_KEY_ENV: str(self.k1)}), self.k1)


if __name__ == "__main__":
    unittest.main()
