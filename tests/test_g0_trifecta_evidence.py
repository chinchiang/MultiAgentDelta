"""#382：G0 致命三要素切腳證據擴充（k8s_network_policy、container_sandbox、tool_allowlist）單元測試。"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g0_trifecta  # noqa: E402
from vibesec_policy import Policy  # noqa: E402


class G0TrifectaEvidenceKindsTest(unittest.TestCase):
    def setUp(self):
        self.project = Policy(ROOT).for_project(ROOT, scope="full")
        self.schema = json.loads((ROOT / "schemas/threat-model.schema.json").read_text(encoding="utf-8"))
        self.validator = Draft202012Validator(self.schema)

    def _findings(self, root: pathlib.Path, *, mitigations: list[str], evidence: dict,
                  leg: str | None = "external_comms", high_impact: list[str] | None = None) -> list[dict]:
        tm = {
            "agents": [{
                "id": "svc-agent",
                "accesses_private_data": True,
                "exposed_to_untrusted_content": True,
                "can_communicate_externally": True,
                "trifecta_leg_cut": leg,
                "mitigations": mitigations,
                "mitigation_evidence": evidence,
                **({"high_impact_tools": high_impact} if high_impact is not None else {}),
            }],
        }
        return g0_trifecta.trifecta_findings(tm, root=root, project=self.project)

    def test_k8s_network_policy_deny_all_and_restricted_pass_while_open_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "k8s").mkdir()
            (root / "k8s/netpol.yaml").write_text(
                "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: deny-all\n"
                "spec:\n  policyTypes: [Egress]\n  egress: []\n---\n"
                "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: corp-only\n"
                "spec:\n  policyTypes: [Egress]\n  egress:\n  - to:\n    - ipBlock:\n        cidr: 10.0.0.0/8\n---\n"
                "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: wide-open\n"
                "spec:\n  policyTypes: [Egress]\n  egress:\n  - to:\n    - ipBlock:\n        cidr: 0.0.0.0/0\n---\n"
                "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: no-egress-type\n"
                "spec:\n  policyTypes: [Ingress]\n  egress: []\n",
                encoding="utf-8",
            )
            for name in ("deny-all", "corp-only"):
                ev = {"egress_allowlist": [{"kind": "k8s_network_policy", "ref": "k8s/netpol.yaml", "name": name}]}
                self.assertEqual(self._findings(root, mitigations=["egress_allowlist"], evidence=ev), [], name)
            for bad_name in ("wide-open", "no-egress-type", "missing-policy"):
                ev = {"egress_allowlist": [{"kind": "k8s_network_policy", "ref": "k8s/netpol.yaml", "name": bad_name}]}
                self.assertEqual(len(self._findings(root, mitigations=["egress_allowlist"], evidence=ev)), 1, bad_name)

    def test_container_sandbox_docker_compose_and_k8s_deployment(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "docker-compose.yml").write_text(yaml.safe_dump({
                "services": {
                    "isolated": {"image": "app:1", "network_mode": "none"},
                    "ro_sandbox": {"image": "app:1", "read_only": True, "cap_drop": ["ALL"]},
                    "weak": {"image": "app:1", "read_only": True},
                }
            }), encoding="utf-8")
            (root / "deploy.yaml").write_text(yaml.safe_dump({
                "apiVersion": "apps/v1", "kind": "Deployment",
                "spec": {"template": {"spec": {"containers": [
                    {"name": "agent", "securityContext": {"readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}},
                    {"name": "weak-agent", "securityContext": {"readOnlyRootFilesystem": True}},
                ]}}},
            }), encoding="utf-8")
            # docker-compose network_mode: none → sandbox & egress_allowlist 皆通過
            for m in ("sandbox", "egress_allowlist"):
                ev = {m: [{"kind": "container_sandbox", "ref": "docker-compose.yml", "target": "isolated"}]}
                self.assertEqual(self._findings(root, mitigations=[m], evidence=ev), [])
            # read_only + cap_drop: ALL → sandbox 通過，egress_allowlist 不通過
            ev_ro = {"sandbox": [{"kind": "container_sandbox", "ref": "docker-compose.yml", "target": "ro_sandbox"}]}
            self.assertEqual(self._findings(root, mitigations=["sandbox"], evidence=ev_ro), [])
            ev_ro_eg = {"egress_allowlist": [{"kind": "container_sandbox", "ref": "docker-compose.yml", "target": "ro_sandbox"}]}
            self.assertEqual(len(self._findings(root, mitigations=["egress_allowlist"], evidence=ev_ro_eg)), 1)
            # 缺 cap_drop: ALL → 失敗
            ev_weak = {"sandbox": [{"kind": "container_sandbox", "ref": "docker-compose.yml", "target": "weak"}]}
            self.assertEqual(len(self._findings(root, mitigations=["sandbox"], evidence=ev_weak)), 1)
            # K8s Deployment
            ev_k8s = {"sandbox": [{"kind": "container_sandbox", "ref": "deploy.yaml", "target": "agent"}]}
            self.assertEqual(self._findings(root, mitigations=["sandbox"], evidence=ev_k8s), [])
            ev_k8s_weak = {"sandbox": [{"kind": "container_sandbox", "ref": "deploy.yaml", "target": "weak-agent"}]}
            self.assertEqual(len(self._findings(root, mitigations=["sandbox"], evidence=ev_k8s_weak)), 1)

    def test_tool_allowlist_json_and_yaml_rejects_high_impact_tools(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "agent.json").write_text(json.dumps({
                "agent": {"safe_tools": ["get_weather", "search_docs"], "risky_tools": ["get_weather", "execute_sql"]},
            }), encoding="utf-8")
            (root / "agent.yaml").write_text(yaml.safe_dump({"tools": {"empty": [], "ok": ["read_faq"]}}), encoding="utf-8")
            ev_ok = {"tool_allowlist": [{"kind": "tool_allowlist", "ref": "agent.json", "field": "agent.safe_tools"}]}
            self.assertEqual(self._findings(root, mitigations=["tool_allowlist"], evidence=ev_ok), [])
            ev_yaml = {"tool_allowlist": [{"kind": "tool_allowlist", "ref": "agent.yaml", "field": "tools.ok"}]}
            self.assertEqual(self._findings(root, mitigations=["tool_allowlist"], evidence=ev_yaml), [])
            for ref, field in (("agent.json", "agent.risky_tools"), ("agent.yaml", "tools.empty"), ("agent.json", "agent.missing")):
                ev_bad = {"tool_allowlist": [{"kind": "tool_allowlist", "ref": ref, "field": field}]}
                self.assertEqual(len(self._findings(root, mitigations=["tool_allowlist"], evidence=ev_bad)), 1, (ref, field))

    def test_symlink_traversal_unknown_kind_and_hitl_remain_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            real = root / "real.json"
            real.write_text(json.dumps({"allowed": ["read_faq"]}), encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(real)
            ev_sym = {"tool_allowlist": [{"kind": "tool_allowlist", "ref": "link.json", "field": "allowed"}]}
            self.assertEqual(len(self._findings(root, mitigations=["tool_allowlist"], evidence=ev_sym)), 1)
            ev_up = {"tool_allowlist": [{"kind": "tool_allowlist", "ref": "../real.json", "field": "allowed"}]}
            self.assertEqual(len(self._findings(root, mitigations=["tool_allowlist"], evidence=ev_up)), 1)
            # 純文字雲端主控台宣告 → 不支援（fail-closed）
            ev_cloud = {"egress_allowlist": [{"kind": "cloud_console", "ref": "aws-sg-123"}]}
            self.assertEqual(len(self._findings(root, mitigations=["egress_allowlist"], evidence=ev_cloud)), 1)

    def test_schema_accepts_all_four_evidence_kinds(self):
        sample = yaml.safe_load((ROOT / "docs/templates/threat-model.yaml").read_text(encoding="utf-8"))
        sample["agents"] = [{
            "id": "a1", "tools": ["read_faq"], "high_impact_tools": [],
            "accesses_private_data": True, "exposed_to_untrusted_content": True, "can_communicate_externally": True,
            "trifecta_leg_cut": "external_comms",
            "mitigations": ["egress_allowlist", "sandbox", "tool_allowlist"],
            "mitigation_evidence": {
                "egress_allowlist": [{"kind": "k8s_network_policy", "ref": "k8s/netpol.yaml", "name": "deny-all"}],
                "sandbox": [{"kind": "container_sandbox", "ref": "docker-compose.yml", "target": "agent"}],
                "tool_allowlist": [{"kind": "tool_allowlist", "ref": "agent.json", "field": "agent.allowed_tools"}],
            },
        }]
        errs = list(self.validator.iter_errors(sample))
        self.assertEqual(errs, [], [e.message for e in errs])


if __name__ == "__main__":
    unittest.main()
