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


class CrossRoundPeerOpinions(unittest.TestCase):
    """#468：交叉輪（第 2、3 輪）審查包的匿名化、遮罩、來源標記與 review_provider 端到端把關。"""

    def test_anonymize_review_provider_single_and_multi_and_subagent(self):
        # 1) review_provider 單筆輸出：剝除 provider、model、prompt_version、note
        raw = {
            "provider": "openai-cloud", "family": "openai", "model": "gpt-5.4", "role": "architecture",
            "prompt_version": "architecture@2026-01-01.1", "data_class": "internal", "state": "ran",
            "round": 1, "note": "ok",
            "opinion": {"verdict": "confirm", "rationale": "缺少授權", "cited_evidence": ["app/api.py:12"]},
        }
        got = rp.anonymize_peer_opinion(raw, expected_round=1)
        self.assertEqual(got, {
            "family": "openai", "round": 1, "role": "architecture",
            "verdict": "confirm", "rationale": "缺少授權", "cited_evidence": ["app/api.py:12"],
        })
        self.assertNotIn("provider", got)
        self.assertNotIn("model", got)

        # 2) review_provider G4 多筆輸出（opinions + general）
        g4_raw = {
            "provider": "gemini-cloud", "family": "google", "model": "gemini-3.8-flash", "role": "architecture",
            "state": "ran", "round": 2,
            "opinion": {
                "opinions": [{"finding_id": "VS-20260101-00000001", "verdict": "refute", "rationale": "已有檢查",
                              "cited_evidence": ["app/auth.py:5"], "provider": "leak", "model": "leak"}],
                "general": {"summary": "大致安全", "concerns": ["注意日誌"]},
            },
        }
        got_g4 = rp.anonymize_peer_opinion(g4_raw, expected_round=2)
        self.assertEqual(got_g4["family"], "google")
        self.assertEqual(got_g4["opinions"], [{"finding_id": "VS-20260101-00000001", "verdict": "refute",
                                               "rationale": "已有檢查", "cited_evidence": ["app/auth.py:5"]}])
        self.assertEqual(got_g4["general"], {"summary": "大致安全", "concerns": ["注意日誌"]})

        # 3) Claude Code sub-agent 同格式 JSON（無 provider / state）
        sub = {"family": "anthropic", "role": "architecture", "round": 1,
               "verdict": "uncertain", "rationale": "需確認部署邊界", "cited_evidence": ["docs/threat-model.yaml:1"]}
        self.assertEqual(rp.anonymize_peer_opinion(sub, expected_round=1), sub)

    def test_anonymize_rejects_invalid_state_round_or_shape(self):
        base = {"family": "openai", "role": "architecture", "round": 1, "state": "ran",
                "opinion": {"verdict": "confirm", "rationale": "r", "cited_evidence": []}}
        for label, bad in [
            ("非 ran 狀態", {**base, "state": "timeout"}),
            ("輪次不符", {**base, "round": 2}),
            ("布林輪次", {**base, "round": True}),
            ("缺 family", {**base, "family": ""}),
            ("缺 role", {**base, "role": ""}),
            ("缺 opinion 內容", {"family": "openai", "role": "architecture", "round": 1, "opinion": {}}),
        ]:
            with self.subTest(label):
                with self.assertRaises(rp.PacketError):
                    rp.anonymize_peer_opinion(bad, expected_round=1)

    def test_build_round2_masks_secrets_in_peers_raises_data_class_and_passes_provider(self):
        import http.server, json, subprocess, tempfile, threading, yaml
        import review_provider

        planted = "sk-" + "M9" * 20
        K = b"unit-test-cross-round-pepper-0123456789"
        with tempfile.TemporaryDirectory() as d:
            repo = pathlib.Path(d) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "app").mkdir(parents=True)
            (repo / "docs/threat-model.yaml").write_text("ref: app/api.py:1\n", encoding="utf-8")
            (repo / "app/api.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                            cwd=repo, check=True, capture_output=True)
            git("init", "-q")
            git("add", "-A")
            git("commit", "-qm", "init")

            peer = {"provider": "openai-cloud", "family": "openai", "model": "gpt-5.4", "role": "architecture",
                    "round": 1, "state": "ran",
                    "opinion": {"verdict": "confirm", "rationale": f"程式寫死 {planted}", "cited_evidence": ["app/api.py:1"]}}
            base = {"data_class": "internal", "finding": {"id": "VS-20260101-00000001"}}
            fake_scan = lambda texts: [planted] if any(planted in t for t in texts.values()) else []

            pkt = rp.build(base, repo, scan=fake_scan, pepper=K, round_no=2, peer_opinions=[peer])
            self.assertEqual(pkt["round"], 2)
            self.assertEqual(pkt["data_class"], "confidential", "peer_opinions 命中祕密也須將 data_class 升至 confidential")
            self.assertNotIn(planted, json.dumps(pkt))
            self.assertIn("[masked hmac-sha256:", pkt["peer_opinions"][0]["rationale"])
            self.assertIn("peer_opinions_note", pkt)

            # 端到端交給 review_provider：假本地端點，驗證 state=ran、round=2、peer_opinions_included=True
            class H(http.server.BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def do_POST(self):
                    self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    body = json.dumps({"model": "m", "choices": [{"message": {"content": json.dumps(
                        {"verdict": "confirm", "rationale": "同意", "cited_evidence": ["app/api.py:1"]})}}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                root = pathlib.Path(d) / "cfg"
                (root / "config/harness/roles").mkdir(parents=True)
                (root / "config/harness/roles/architecture.md").write_text("---\nprompt_version: architecture@2026-01-01.1\n---\n角色\n")
                (root / "config/providers.yaml").write_text(yaml.safe_dump({
                    "providers": {"onprem": {
                        "family": "deepseek", "kind": "openai_compatible",
                        "base_url": f"http://127.0.0.1:{srv.server_address[1]}",
                        "api_key_env": "K", "model": "m", "timeout_seconds": 5,
                        "allowed_data_classes": ["public", "internal", "confidential"], "enabled": True}},
                    "rotation": {"sensitive_data_providers": ["onprem"],
                                 "budget": {"max_calls_per_run": 400, "max_calls_per_finding": 24}},
                }))
                skey = pathlib.Path(d) / "test-signing-key"
                subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(skey), "-q"], check=True, timeout=30)
                skey.chmod(0o600)
                import vibesec_signing
                res = review_provider.call("onprem", "architecture", "internal", pkt, root,
                                           {"K": "k", rp.PEPPER_ENV: K.decode(), "HOME": d,
                                            vibesec_signing.SIGNING_KEY_ENV: str(skey)})
            finally:
                srv.shutdown()
                srv.server_close()
            self.assertEqual(res["state"], "ran", res)
            self.assertEqual(res["round"], 2)
            self.assertIs(res["peer_opinions_included"], True)
            self.assertIn("call_record", res)
            self.assertEqual(res["call_record"]["payload"]["review_scope"]["commit"], pkt["review_scope"]["commit"])


if __name__ == "__main__":
    unittest.main()
