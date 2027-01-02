"""G4 審查呼叫紀錄簽章與計入驗證測試（#321、ADR 0007）。

涵蓋：
  1. count_opinions 逐條計入規則（缺 raw_ref、簽章無效、公鑰不在 allowed_signers、受審 commit 不同、
     第 1 輪 peer_opinions_included=true、verdict 不符、rationale 差一個字元 → 各自不計入且原因各不相同；
     全部成立 → 計入；claude-code-subagent 免附呼叫紀錄）。
  2. 兩個 family（sub-agent ＋ 有效呼叫紀錄的 openai-cloud）→ family 數 2；
     拿掉 openai-cloud 的呼叫紀錄 → family 數 1、G4 incomplete、status_reason 點名該筆，
     且不是整份紀錄違規（sub-agent 發現的 blocking 問題仍照常交人工裁決）。
  3. ssh-keygen 不在 PATH → G4 incomplete（工具缺席），不是 pass 也不是 crash。
  4. allowed_signers 為空 → 外部意見都不計入，原因寫明「沒有受信任的簽章公鑰」。
  5. review_provider 產出的 ran / refused / timeout / error 呼叫紀錄皆通過簽章與 call-record schema，
     且 ran 含 review_scope（git blob ID 與 git rev-parse 一致）、round、peer_opinions_included、packet_sha256。
"""
from __future__ import annotations
import copy
import http.server
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import yaml
from jsonschema import Draft202012Validator

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review  # noqa: E402
import review_packet  # noqa: E402
import review_provider  # noqa: E402
import vibesec_provenance as provenance  # noqa: E402
import vibesec_signing  # noqa: E402
from g4_static import LLM_CONTROL  # noqa: E402


def _gen_key(path: pathlib.Path) -> str:
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(path), "-q"], check=True, timeout=30)
    path.chmod(0o600)
    pub = pathlib.Path(str(path) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
    return " ".join(pub)


def _signed_call_record(payload: dict, key_path: pathlib.Path, *, namespace: str = vibesec_signing.NAMESPACE) -> dict:
    raw = vibesec_signing.canonical_bytes(payload)
    sig = vibesec_signing.sign(raw, key_path, namespace=namespace)
    return {"payload": payload, "signature": sig, "namespace": namespace, "sha256": vibesec_signing.payload_sha256(payload)}


class CountOpinionsTests(unittest.TestCase):
    """純函式 count_opinions 逐條計入規則（使用真實 ssh-keygen 簽章與驗證）。"""

    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vibesec-g4-call-test-")
        cls.tmp = pathlib.Path(cls._td.name)
        cls.key_ok = cls.tmp / "trusted-key"
        cls.key_other = cls.tmp / "untrusted-key"
        pub_ok = _gen_key(cls.key_ok)
        _gen_key(cls.key_other)
        cls.allowed = cls.tmp / "allowed_signers"
        cls.allowed.write_text(f'reviewer@example.com namespaces="{vibesec_signing.NAMESPACE}" {pub_ok}\n', encoding="utf-8")
        cls.empty_allowed = cls.tmp / "empty_signers"
        cls.empty_allowed.write_text("# 尚未登錄公鑰\n", encoding="utf-8")
        cls.verify_fn = staticmethod(lambda data, sig: vibesec_signing.verify(data, sig, cls.allowed))

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _base_record_and_call(self):
        commit = "1" * 40
        ref = "reviews/g4/calls/" + "a" * 64 + ".json"
        rec = g4_review._example()
        rec["commit"] = commit
        rec["findings"][0]["opinions"] = [
            {
                "role": "identity-authz", "provider": "claude-code-subagent", "family": "anthropic",
                "model": "claude-sonnet-5-5", "prompt_version": "identity-authz@2026-10-03.1",
                "round": 1, "verdict": "confirm", "rationale": "subagent rationale",
            },
            {
                "role": "identity-authz", "provider": "openai-cloud", "family": "openai",
                "model": "gpt-5", "prompt_version": "identity-authz@2026-10-03.1",
                "round": 1, "verdict": "confirm", "rationale": "exact rationale text",
                "raw_ref": ref,
            },
        ]
        payload = {
            "schema_version": "1.0",
            "called_at": "2026-10-05T08:00:00Z",
            "provider": "openai-cloud",
            "family": "openai",
            "requested_model": "gpt-5",
            "model": "gpt-5",
            "role": "identity-authz",
            "prompt_version": "identity-authz@2026-10-03.1",
            "data_class": "internal",
            "state": "ran",
            "packet_sha256": "b" * 64,
            "round": 1,
            "peer_opinions_included": False,
            "review_scope": {"commit": commit, "files": {"app/main.py": "c" * 40}},
            "opinion": {"verdict": "confirm", "rationale": "exact rationale text", "cited_evidence": ["app/main.py:1"]},
        }
        return rec, ref, payload

    def test_all_valid_counts_both_subagent_and_external(self):
        rec, ref, payload = self._base_record_and_call()
        calls = {ref: _signed_call_record(payload, self.key_ok)}
        res = g4_review.count_opinions(rec, calls, self.verify_fn)
        self.assertEqual([r["counted"] for r in res], [True, True])
        self.assertEqual([r["reason"] for r in res], [None, None])

    def test_review_diagnostics_distinguish_call_evidence(self):
        from review_boundaries import opinion_gaps
        rec, ref, payload = self._base_record_and_call()
        calls = {ref: _signed_call_record(payload, self.key_ok)}
        verified = g4_review.count_opinions(rec, calls, self.verify_fn)
        self.assertEqual(opinion_gaps(verified), dict(exempt=1, rejected=0, repeated=0, distinct=1))
        first = dict(payload, peer_opinions_included=True)
        calls[ref] = _signed_call_record(first, self.key_ok)
        mixed = g4_review.count_opinions(rec, calls, self.verify_fn)
        self.assertEqual(opinion_gaps(mixed), dict(exempt=1, rejected=1, repeated=0, distinct=0))

    def test_each_failure_rule_has_distinct_reason(self):
        reasons: dict[str, str] = {}

        # 1. 缺 raw_ref
        rec, ref, payload = self._base_record_and_call()
        del rec["findings"][0]["opinions"][1]["raw_ref"]
        r1 = g4_review.count_opinions(rec, {}, self.verify_fn)[1]
        self.assertFalse(r1["counted"])
        reasons["missing_raw_ref"] = r1["reason"]

        # 2. 簽章無效（內容被改動）
        rec, ref, payload = self._base_record_and_call()
        cr = _signed_call_record(payload, self.key_ok)
        cr["payload"] = {**cr["payload"], "packet_sha256": "f" * 64}
        r2 = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)[1]
        self.assertFalse(r2["counted"])
        reasons["invalid_sig"] = r2["reason"]

        # 3. 公鑰不在 allowed_signers
        rec, ref, payload = self._base_record_and_call()
        cr = _signed_call_record(payload, self.key_other)
        r3 = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)[1]
        self.assertFalse(r3["counted"])
        reasons["untrusted_key"] = r3["reason"]

        # 4. 受審 commit 不同
        rec, ref, payload = self._base_record_and_call()
        payload["review_scope"]["commit"] = "2" * 40
        cr = _signed_call_record(payload, self.key_ok)
        r4 = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)[1]
        self.assertFalse(r4["counted"])
        reasons["wrong_commit"] = r4["reason"]

        # 5. 第 1 輪 peer_opinions_included: true
        rec, ref, payload = self._base_record_and_call()
        payload["peer_opinions_included"] = True
        cr = _signed_call_record(payload, self.key_ok)
        r5 = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)[1]
        self.assertFalse(r5["counted"])
        reasons["r1_peer_opinions"] = r5["reason"]

        # 6. verdict 不符
        rec, ref, payload = self._base_record_and_call()
        payload["opinion"]["verdict"] = "refute"
        cr = _signed_call_record(payload, self.key_ok)
        r6 = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)[1]
        self.assertFalse(r6["counted"])
        reasons["wrong_verdict"] = r6["reason"]

        # 7. rationale 差一個字元
        rec, ref, payload = self._base_record_and_call()
        payload["opinion"]["rationale"] = "exact rationale texT"
        cr = _signed_call_record(payload, self.key_ok)
        r7 = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)[1]
        self.assertFalse(r7["counted"])
        reasons["wrong_rationale"] = r7["reason"]

        # 7 個原因皆非空且互不相同
        self.assertEqual(len(set(reasons.values())), 7, reasons)

    def test_review_summary_multi_finding_call_record(self):
        rec, ref, payload = self._base_record_and_call()
        fid = rec["findings"][0]["id"]
        payload["opinion"] = {
            "opinions": [{"finding_id": fid, "verdict": "confirm", "rationale": "exact rationale text"}],
            "general": {"summary": "ok", "concerns": []},
        }
        cr = _signed_call_record(payload, self.key_ok)
        res = g4_review.count_opinions(rec, {ref: cr}, self.verify_fn)
        self.assertEqual([r["counted"] for r in res], [True, True])


class EvaluateAndGateCallRecordTests(unittest.TestCase):
    """evaluate() 與 derive_gate() 的呼叫紀錄整合驗證。"""

    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vibesec-g4-gate-call-")
        cls.tmp = pathlib.Path(cls._td.name)
        cls.key_ok = cls.tmp / "trusted-key"
        pub_ok = _gen_key(cls.key_ok)
        cls.allowed = cls.tmp / "allowed_signers"
        cls.allowed.write_text(f'reviewer@example.com namespaces="{vibesec_signing.NAMESPACE}" {pub_ok}\n', encoding="utf-8")
        cls.empty_allowed = cls.tmp / "empty_signers"
        cls.empty_allowed.write_text("# empty\n", encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def setUp(self):
        self.cfg = g4_review.load_cfg()
        self.controls = g4_review.known_controls()

    def _two_family_record(self):
        commit = "1" * 40
        ref = "reviews/g4/calls/" + "d" * 64 + ".json"
        rec = g4_review._example()
        rec["commit"] = commit
        rec["findings"][0]["opinions"] = [
            {
                "role": "identity-authz", "provider": "claude-code-subagent", "family": "anthropic",
                "model": "claude-sonnet-5-5", "prompt_version": "identity-authz@2026-10-03.1",
                "round": 1, "verdict": "confirm", "rationale": "subagent rationale",
            },
            {
                "role": "identity-authz", "provider": "openai-cloud", "family": "openai",
                "model": "gpt-5", "prompt_version": "identity-authz@2026-10-03.1",
                "round": 1, "verdict": "confirm", "rationale": "openai rationale",
                "raw_ref": ref,
            },
        ]
        rec["findings"][0]["requires_human"] = True
        payload = {
            "schema_version": "1.0",
            "called_at": "2026-10-05T08:00:00Z",
            "provider": "openai-cloud",
            "family": "openai",
            "requested_model": "gpt-5",
            "model": "gpt-5",
            "role": "identity-authz",
            "prompt_version": "identity-authz@2026-10-03.1",
            "data_class": "internal",
            "state": "ran",
            "packet_sha256": "e" * 64,
            "round": 1,
            "peer_opinions_included": False,
            "review_scope": {"commit": commit, "files": {"app/main.py": "c" * 40}},
            "opinion": {"verdict": "confirm", "rationale": "openai rationale"},
        }
        return rec, ref, _signed_call_record(payload, self.key_ok)

    def test_project_requires_matching_signed_first_rounds(self):
        rec, _, cr = self._two_family_record()
        rec.update(data_class="confidential", findings=[])
        cfg = copy.deepcopy(self.cfg)
        cfg["local_providers"] = ["first", "second"]
        calls = {}
        for index, row in enumerate(rec["providers"]):
            name = cfg["local_providers"][index]
            ref = "reviews/g4/calls/" + ("ab"[index] * 64) + ".json"
            row.update(provider=name, raw_ref=ref)
            cfg["provider_classes"][name] = ["confidential"]
            cfg["provider_enabled"][name] = True
            cfg["provider_family"][name] = row["family"]
            payload = dict(cr["payload"], provider=name, model=row["model"], family=row["family"],
                           data_class="confidential", requested_model=row["model"])
            calls[ref] = _signed_call_record(payload, self.key_ok)

        def check():
            return g4_review.evaluate_project(rec, cfg, self.controls, call_records=calls,
                verify_call=lambda data, sig: vibesec_signing.verify(data, sig, self.allowed))

        result = check()
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["families"], 2)
        for change in [dict(round=2), dict(peer_opinions_included=True),
                       dict(review_scope=dict(commit=rec["commit"], files={"other.py": "a" * 40}))]:
            calls[ref] = _signed_call_record({**payload, **change}, self.key_ok)
            result = check()
            self.assertLess(result["families"], 2)
            self.assertTrue(result["incomplete"])

    def test_project_counts_only_signed_model_and_each_findings_first_round(self):
        rec, ref, cr = self._two_family_record()
        cfg = copy.deepcopy(self.cfg)
        rec["data_class"] = "confidential"
        cfg["local_providers"] = ["first", "second"]
        calls = {}
        finding = rec["findings"][0]
        for row, op, name in zip(rec["providers"], finding["opinions"], cfg["local_providers"]):
            row.update(provider=name)
            cfg["provider_classes"][name] = ["confidential"]
            cfg["provider_enabled"][name] = True
            cfg["provider_family"][name] = row["family"]
            op.update(provider=name, raw_ref="reviews/g4/calls/" + name[0] * 64 + ".json")
            if name == "second":
                op["raw_ref"] = ref
            payload = dict(cr["payload"], provider=name, model=op["model"], family=row["family"],
                           data_class="confidential", requested_model=op["model"],
                           opinion=dict(verdict=op["verdict"], rationale=op["rationale"]))
            calls[op["raw_ref"]] = _signed_call_record(payload, self.key_ok)

        def check():
            ev = g4_review.evaluate_project(rec, cfg, self.controls, call_records=calls,
                verify_call=lambda data, sig: vibesec_signing.verify(data, sig, self.allowed))
            self.assertEqual(ev["errors"], [])
            return ev

        self.assertEqual(check()["families"], 2)
        op["model"] = "claude-sonnet-5-5"
        calls[ref] = _signed_call_record(dict(payload, model=op["model"]), self.key_ok)
        self.assertEqual(check()["families"], 1)
        op["model"] = row["model"]
        calls[ref] = _signed_call_record(payload, self.key_ok)
        other = copy.deepcopy(finding)
        other["id"] = "VS-20261005-1234abcd"
        rec["findings"].append(other)
        other["opinions"][1]["raw_ref"] = "reviews/g4/calls/" + "b" * 64 + ".json"
        cross = "reviews/g4/calls/" + "c" * 64 + ".json"
        other["opinions"].append(dict(op, round=2, raw_ref=cross))
        calls[cross] = _signed_call_record(dict(payload, round=2, peer_opinions_included=True), self.key_ok)
        ev = check()
        self.assertEqual(ev["families"], 2)
        self.assertTrue(any(other["id"] in msg and "首輪" in msg for msg in ev["incomplete"]))

    def test_two_families_drop_to_one_when_call_record_removed(self):
        rec, ref, cr = self._two_family_record()
        vf = lambda data, sig: vibesec_signing.verify(data, sig, self.allowed)

        # 有有效呼叫紀錄 → family 數 2
        ev_ok = g4_review.evaluate(rec, self.cfg, self.controls, None, call_records={ref: cr}, verify_call=vf)
        self.assertEqual(ev_ok["errors"], [])
        self.assertEqual(ev_ok["families"], 2)

        # 拿掉 openai 的呼叫紀錄 → family 數 1、不是整份違規、G4 incomplete、status_reason 點名該筆，
        # 且 sub-agent 發現的 blocking 問題仍照常待人工裁決
        ev_drop = g4_review.evaluate(rec, self.cfg, self.controls, None, call_records={}, verify_call=vf)
        self.assertEqual(ev_drop["errors"], [])
        self.assertEqual(ev_drop["families"], 1)
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, ev_drop, None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("openai-cloud", gate["status_reason"])
        self.assertIn(rec["findings"][0]["id"], gate["status_reason"])
        self.assertEqual(gate["findings_count"]["blocking"], 1)
        self.assertTrue(ev_drop["findings"][0]["requires_human"])

    def test_empty_allowed_signers_rejects_external_with_explicit_reason(self):
        rec, ref, cr = self._two_family_record()
        vf_empty = lambda data, sig: vibesec_signing.verify(data, sig, self.empty_allowed)
        ev = g4_review.evaluate(rec, self.cfg, self.controls, None, call_records={ref: cr}, verify_call=vf_empty)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["families"], 1)
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, ev, None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("沒有受信任的簽章公鑰", gate["status_reason"])

    def test_ssh_keygen_missing_produces_incomplete_without_crash(self):
        rec, ref, cr = self._two_family_record()
        vf_real = lambda data, sig: vibesec_signing.verify(data, sig, self.allowed)
        with mock.patch("shutil.which", return_value=None):
            ev = g4_review.evaluate(rec, self.cfg, self.controls, None, call_records={ref: cr}, verify_call=vf_real)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["families"], 1)
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, ev, None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("ssh-keygen", gate["status_reason"])

    def test_absent_provider_states_do_not_require_call_records(self):
        for state in ("missing", "timeout", "error", "refused"):
            with self.subTest(state=state):
                rec = g4_review._example()
                rec["findings"] = []
                rec["coverage"] = [{"control_id": LLM_CONTROL, "state": "pass", "reason": None}]
                rec["providers"][1]["state"] = state
                ev = g4_review.evaluate(rec, self.cfg, self.controls, None, call_records={},
                                        verify_call=lambda d, s: vibesec_signing.verify(d, s, self.allowed))
                self.assertEqual(ev["errors"], [])
                self.assertEqual(ev["families"], 1)


class ProviderCallRecordEndToEndTests(unittest.TestCase):
    """review_provider.call 端到端呼叫紀錄測試（ran / refused / timeout / error + review_scope + peer_opinions）。"""

    def test_all_non_missing_states_signed_and_valid_against_schema(self):
        schema = Draft202012Validator(
            json.loads((ROOT / "schemas/call-record.schema.json").read_text(encoding="utf-8")),
            format_checker=Draft202012Validator.FORMAT_CHECKER,
        )
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(body)
                model = body["model"]
                if model == "slow":
                    time.sleep(1.5)
                if model == "boom":
                    self.send_response(500); self.end_headers(); self.wfile.write(b"err"); return
                content = json.dumps({"verdict": "confirm", "confidence": 0.9, "rationale": "ok", "cited_evidence": ["a.py:1"]})
                resp = {"model": model + "-served", "choices": [{"message": {"content": content}}]}
                try:
                    self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(resp).encode())
                except BrokenPipeError:
                    pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with tempfile.TemporaryDirectory(prefix="vibesec-prov-e2e-") as d:
                D = pathlib.Path(d)
                # 建立 git repo 測 review_scope 的 git blob ID
                repo = D / "repo"
                (repo / "docs").mkdir(parents=True)
                (repo / "app").mkdir(parents=True)
                (repo / "docs/threat-model.yaml").write_text("version: 1\nevidence: app/auth.py:1\n", encoding="utf-8")
                (repo / "app/auth.py").write_text("def check_auth(user): return user is not None\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
                subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
                subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
                subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
                subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)
                commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()
                want_blob = subprocess.run(["git", "-C", str(repo), "rev-parse", f"{commit}:app/auth.py"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()

                # 設定 providers + role + signing key + pepper
                (D / "config/harness/roles").mkdir(parents=True)
                (D / "config/harness/roles/architecture.md").write_text("---\nprompt_version: architecture@2026-01-01.1\n---\nrole\n", encoding="utf-8")
                mk = lambda model, **kw: {"family": "openai", "kind": "openai_compatible", "base_url": base,
                                          "api_key_env": "K", "model": model, "timeout_seconds": 0.4,
                                          "allowed_data_classes": ["public", "internal", "confidential"], "enabled": True, **kw}
                (D / "config/providers.yaml").write_text(yaml.safe_dump({"providers": {
                    "ok": mk("m"), "slow": mk("slow"), "boom": mk("boom"),
                    "pub": mk("m", allowed_data_classes=["public"]),
                }, "rotation": {"sensitive_data_providers": ["ok", "slow", "boom"], "budget": {"max_calls_per_run": 400, "max_calls_per_finding": 24}}}), encoding="utf-8")
                skey = D / "key"
                pub = _gen_key(skey)
                allowed = D / "allowed_signers"
                allowed.write_text(f't namespaces="{vibesec_signing.NAMESPACE}" {pub}\n', encoding="utf-8")
                pepper = "p" * 40
                env = {"K": "sk-test", provenance.PEPPER_ENV: pepper, "HOME": str(D), vibesec_signing.SIGNING_KEY_ENV: str(skey)}

                # 用 review_packet 建審查包，確認 review_scope 與 git rev-parse 一致
                pkt = review_packet.build(
                    {"data_class": "internal", "finding": {"id": "VS-20260101-00000000"}},
                    repo, commit=commit, round_no=1, scan=lambda *a: [], pepper=pepper.encode(),
                )
                self.assertEqual(pkt["review_scope"]["commit"], commit)
                self.assertEqual(pkt["review_scope"]["files"].get("app/auth.py"), want_blob)

                # 無簽章私鑰 → state=missing，不送任何請求
                n0 = len(seen)
                r_miss = review_provider.call("ok", "architecture", "internal", pkt, D, {"K": "sk-test", provenance.PEPPER_ENV: pepper, "HOME": str(D)})
                self.assertEqual(r_miss["state"], "missing")
                self.assertEqual(len(seen), n0)
                self.assertNotIn("call_record", r_miss)

                # ran / refused / timeout / error 全部寫出合法且可驗證的呼叫紀錄
                for prov, want_state in (("ok", "ran"), ("pub", "refused"), ("slow", "timeout"), ("boom", "error")):
                    with self.subTest(provider=prov, want_state=want_state):
                        res = review_provider.call(prov, "architecture", "internal", pkt, D, env)
                        self.assertEqual(res["state"], want_state)
                        cr = res.get("call_record")
                        self.assertIsInstance(cr, dict)
                        self.assertEqual(list(schema.iter_errors(cr)), [])
                        ok_sig, _ = vibesec_signing.verify(vibesec_signing.canonical_bytes(cr["payload"]), cr["signature"], allowed)
                        self.assertTrue(ok_sig)
                        if want_state == "ran":
                            self.assertEqual(cr["payload"]["review_scope"]["commit"], commit)
                            self.assertEqual(cr["payload"]["review_scope"]["files"].get("app/auth.py"), want_blob)
                            self.assertEqual(cr["payload"]["round"], 1)
                            self.assertIs(cr["payload"]["peer_opinions_included"], False)
                            self.assertEqual(len(cr["payload"]["packet_sha256"]), 64)

                # 審查包夾帶其他意見 → peer_opinions_included 必為 True
                pkt_r2 = provenance.seal(
                    {"finding": {"id": "VS-20260101-00000000"}, "round": 2,
                     "peer_opinions": [{"verdict": "refute", "rationale": "x"}],
                     "review_scope": {"commit": commit, "files": {"app.py": want_blob}}},
                    "review-packet", pepper.encode(),
                )
                r2 = review_provider.call("ok", "architecture", "internal", pkt_r2, D, env)
                self.assertEqual(r2["state"], "ran")
                self.assertIs(r2["call_record"]["payload"]["peer_opinions_included"], True)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
