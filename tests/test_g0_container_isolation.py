"""#718：G0 致命三要素以 container_isolation 證據（docker compose）證明 read_only_data，切斷私有資料這一腳。"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import g0_trifecta  # noqa: E402
from vibesec_policy import Policy, temp_policy_root  # noqa: E402

GOOD_SERVICE = {
    "image": "agent@sha256:" + "0" * 64,
    "volumes": ["repo:/work", {"type": "volume", "source": "claude-home", "target": "/home/agent/.claude"}],
    "environment": ["GH_TOKEN", "ANTHROPIC_API_KEY"],
}
GOOD_VOLUMES = {"repo": {}, "claude-home": None}
# 切腳規則表：允許清單以暫存檔注入，不依賴 repo 的 config/g0/leg-cuts.yaml（本 repo 的允許清單另以 PR 加入）
RULE_TABLE = ("version: 1\nlegs:\n  external_comms:\n    deny_all_of: [[Bash], [WebFetch], [WebSearch]]\n"
              "  private_data:\n    container_isolation:\n      env_allowlist: [GH_TOKEN, ANTHROPIC_API_KEY]\n")


class ContainerIsolationTest(unittest.TestCase):
    def setUp(self):
        policy_root = self.enterContext(temp_policy_root())
        self.project = Policy(policy_root).for_project(policy_root, scope="full")
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = pathlib.Path(self._dir.name)
        table = self.root / "rule-table.yaml"
        table.write_text(RULE_TABLE, encoding="utf-8")
        patcher = mock.patch.object(g0_trifecta, "LEG_CUT_CONFIG", table)
        patcher.start()
        self.addCleanup(patcher.stop)

    def compose(self, service: dict | None = None, volumes: dict | None = None, rel: str = "sandbox/compose.yaml",
                **top) -> str:
        doc = {"services": {"agent": GOOD_SERVICE if service is None else service},
               "volumes": GOOD_VOLUMES if volumes is None else volumes, **top}
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        return rel

    def findings(self, rel: str, target: str = "agent", mitigation: str = "read_only_data",
                 leg: str | None = "private_data") -> list[dict]:
        tm = {"agents": [{
            "id": "c-agent", "accesses_private_data": True, "exposed_to_untrusted_content": True,
            "can_communicate_externally": True, "trifecta_leg_cut": leg, "mitigations": [mitigation],
            "mitigation_evidence": {mitigation: [{"kind": "container_isolation", "ref": rel, "target": target}]},
        }]}
        return g0_trifecta.trifecta_findings(tm, root=self.root, project=self.project)

    def test_isolated_service_cuts_private_data_leg(self):
        self.assertEqual(self.findings(self.compose()), [])

    def assert_refused(self, rel: str, why: str, **kw):
        out = self.findings(rel, **kw)
        self.assertEqual(len(out), 1, why)
        self.assertIn(why, out[0]["reason"])

    def test_host_mounts_are_refused(self):
        for spec, why in [("/home/me:/home/agent", "bind mount"), ("./:/work", "bind mount"),
                          ("~/.ssh:/root/.ssh", "bind mount"), ("../x:/x", "bind mount"),
                          ("/var/run/docker.sock:/var/run/docker.sock", "bind mount"),
                          ("${HOME}:/h", "無法驗證"), ("C:\\Users\\me:/h", "無法驗證"),
                          ({"type": "bind", "source": "/etc", "target": "/etc"}, "bind mount"),
                          ({"type": "volume", "source": "/srv", "target": "/srv"}, "bind mount"),
                          ({"type": "npipe", "source": "x", "target": "/x"}, "不允許的掛載類型")]:
            with self.subTest(spec=spec):
                self.assert_refused(self.compose({**GOOD_SERVICE, "volumes": [spec]}), why)

    def test_named_volume_backed_by_host_path_is_refused(self):
        for decl, why in [({"driver_opts": {"type": "none", "o": "bind", "device": "/home/me"}}, "driver_opts"),
                          ({"external": True}, "external"),
                          ({"driver": "some-plugin"}, "driver"),
                          ({"name": "preexisting_vol"}, "name"), ({"labels": {"a": "${VOL}"}}, "無法驗證")]:
            with self.subTest(decl=decl):
                self.assert_refused(self.compose(volumes={**GOOD_VOLUMES, "repo": decl}), why)
        self.assert_refused(self.compose(volumes={"claude-home": None}), "未在頂層 volumes 宣告")
        self.assertEqual(self.findings(self.compose(volumes={"repo": {"driver": "local"}, "claude-home": {}})), [])

    def test_host_privileges_and_side_channels_are_refused(self):
        for extra, why in [({"privileged": True}, "privileged"), ({"cap_add": ["SYS_ADMIN"]}, "cap_add"),
                           ({"devices": ["/dev/sda:/dev/sda"]}, "devices"), ({"env_file": ".env"}, "env_file"),
                           ({"volumes_from": ["other"]}, "volumes_from"), ({"secrets": ["k"]}, "secrets"),
                           ({"configs": ["c"]}, "configs"), ({"extends": {"service": "base"}}, "extends"),
                           ({"pid": "host"}, "pid"), ({"ipc": "host"}, "ipc"), ({"network_mode": "host"}, "network_mode"),
                           ({"userns_mode": "host"}, "userns_mode"),
                           ({"pid": "service:other"}, "pid"), ({"pid": "container:other"}, "pid"),
                           ({"ipc": "service:other"}, "ipc"),
                           ({"security_opt": ["seccomp=unconfined"]}, "security_opt"),
                           ({"security_opt": ["apparmor:unconfined"]}, "security_opt")]:
            with self.subTest(extra=extra):
                self.assert_refused(self.compose({**GOOD_SERVICE, **extra}), why)
        harmless = {"privileged": False, "cap_add": [], "devices": [], "network_mode": "none",
                    "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"]}
        self.assertEqual(self.findings(self.compose({**GOOD_SERVICE, **harmless})), [])

    def test_keys_outside_the_service_allowlist_are_refused(self):
        # code review 實測可繞過黑名單的寫法：改用允許清單後，未列入的鍵一律不採信
        for extra, why in [({"device_cgroup_rules": ["b 8:* rmw"]}, "device_cgroup_rules"),
                           ({"develop": {"watch": [{"action": "sync", "path": "/home", "target": "/h"}]}}, "develop"),
                           ({"cgroup": "host"}, "cgroup"), ({"runtime": "runc"}, "runtime"),
                           ({"security_opt": ["label=disable"]}, "security_opt"),
                           ({"build": {"context": ".", "ssh": ["default"]}}, "ssh"),
                           ({"build": {"context": ".", "secrets": ["k"]}}, "secrets"),
                           ({"build": {"context": ".", "args": ["GH_TOKEN"]}}, "args")]:
            with self.subTest(extra=extra):
                self.assert_refused(self.compose({**GOOD_SERVICE, **extra}), why)

    def test_interpolation_anywhere_in_the_service_is_refused(self):
        for extra in ({"network_mode": "${NM}"}, {"pid": "${P}"}, {"security_opt": ["${S}"]},
                      {"command": ["sh", "-c", "echo $HOME"]}, {"image": "agent:${TAG}"}):
            with self.subTest(extra=extra):
                self.assert_refused(self.compose({**GOOD_SERVICE, **extra}), "變數展開")

    def test_dotenv_next_to_compose_is_refused(self):
        # .env 會被 docker compose 讀來展開變數，也能設 COMPOSE_FILE 合併其他檔案
        rel = self.compose()
        (self.root / "sandbox/.env").write_text("COMPOSE_FILE=compose.yaml:evil.yaml\n", encoding="utf-8")
        self.assert_refused(rel, ".env")

    def test_top_level_keys_outside_the_allowlist_are_refused(self):
        for top, why in [({"secrets": {"k": {"file": "/home/me/.ssh/id"}}}, "secrets"),
                         ({"configs": {"c": {"file": "/etc/passwd"}}}, "configs")]:
            with self.subTest(top=top):
                self.assert_refused(self.compose(**top), why)
        self.assertEqual(self.findings(self.compose(**{"name": "sandbox", "x-common": {"a": 1}, "networks": {"n": {}}})), [])

    def test_compose_level_merges_are_refused(self):
        self.assert_refused(self.compose(include=["other.yaml"]), "include")
        for override in ("compose.override.yaml", "docker-compose.override.yml"):
            with self.subTest(override=override):
                rel = self.compose()
                (self.root / "sandbox" / override).write_text("services: {}\n", encoding="utf-8")
                self.assert_refused(rel, "override")
                (self.root / "sandbox" / override).unlink()

    def test_ambiguous_service(self):
        rel = self.compose()
        good = "services: {agent: {image: sample}}"
        for text in ("services: {}\n" + good, "---\n{}\n---\n" + good,
                     "services: {agent: {image: sample, 2: true}}"):
            with self.subTest(text=text):
                (self.root / rel).write_text(text, encoding="utf-8")
                try:
                    self.assert_refused(rel, "無法解析")
                except TypeError:
                    self.fail("無效鍵必須回報原因")
        self.assert_refused(self.compose({}), "image")

    def test_invalid_optional_fields(self):
        for key, value in (("env_file", []), ("env_file", None), ("volumes", False), ("security_opt", {})):
            with self.subTest(key=key, value=value):
                self.assert_refused(self.compose({**GOOD_SERVICE, key: value}), key)
        self.assert_refused(self.compose(volumes={**GOOD_VOLUMES, "repo": False}), "宣告無法驗證")

    def test_recursive_alias(self):
        rel = self.compose()
        path = self.root / rel
        path.write_text("services: {agent: {image: a, command: &args [*args]}}", encoding="utf-8")
        try:
            self.assert_refused(rel, "無法解析")
        except RecursionError:
            self.fail("循環參照應拒絕採信")
        path.write_text("services: {agent: {image: a, command: &args [a], entrypoint: *args}}", encoding="utf-8")
        self.assertEqual(self.findings(rel), [])

    def test_deep_shared_command(self):
        value = "$VALUE"
        for _ in range(sys.getrecursionlimit() + 1):
            value = [value]
        try:
            self.assertTrue(g0_trifecta._interpolated_at(value, ".command"))
        except RecursionError:
            self.fail("深層子樹應可回報變數位置")

    def test_build_inputs(self):
        self.compose()
        box = self.root / "sandbox"
        (self.root / "other").write_text("FROM scratch", encoding="utf-8")
        (box / "link").symlink_to(self.root / "other")
        for value in (False, 0, ["."], ""):
            with self.subTest(value=value):
                self.assert_refused(self.compose({"build": {"context": value}}), "build.context")
        for value in ("../other", "link", "missing", ".", False):
            with self.subTest(value=value):
                self.assert_refused(self.compose({"build": {"dockerfile": value}}), "dockerfile")

    def test_build_context_requires_existing_directory(self):
        for ctx in ("not-created", "compose.yaml"):
            with self.subTest(context=ctx):
                self.assert_refused(self.compose({**GOOD_SERVICE, "build": ctx}), "build.context")

    def test_build_context_must_be_a_subdirectory(self):
        for build, why in [({"context": ".."}, "build.context"), ({"context": "../.."}, "build.context"),
                           ("..", "build.context"), ({"context": "/"}, "build.context"),
                           ({"context": ".", "additional_contexts": {"x": ".."}}, "additional_contexts"),
                           ({"context": "${CTX}"}, "build.context")]:
            with self.subTest(build=build):
                self.assert_refused(self.compose({**GOOD_SERVICE, "build": build}), why)
        (self.root / "sandbox/Dockerfile").write_text("FROM scratch", encoding="utf-8")
        for build in ({"context": ".", "dockerfile": "Dockerfile"}, "."):
            with self.subTest(build=build):
                self.assertEqual(self.findings(self.compose({**GOOD_SERVICE, "build": build})), [])

    def test_environment_only_passes_allowlisted_names_through(self):
        for env, why in [(["HOME_DIR"], "允許清單"), ({"AWS_PROFILE": None}, "允許清單"),
                         (["GH_TOKEN=abc"], "寫死"), ({"GH_TOKEN": "abc"}, "寫死"),
                         ({"GH_TOKEN": "${OTHER}"}, "寫死"), ("GH_TOKEN", "無法驗證")]:
            with self.subTest(env=env):
                self.assert_refused(self.compose({**GOOD_SERVICE, "environment": env}), why)
        for env in ({"GH_TOKEN": None, "ANTHROPIC_API_KEY": "${ANTHROPIC_API_KEY}"}, ["GH_TOKEN"], [], None):
            with self.subTest(env=env):
                self.assertEqual(self.findings(self.compose({**GOOD_SERVICE, "environment": env})), [])

    def test_missing_allowlist_is_fail_closed(self):
        rel = self.compose()
        cfg = self.root / "leg-cuts.yaml"
        for body in (None, "version: 1\nlegs: {}\n"):
            with self.subTest(body=body):
                if body is not None:
                    cfg.write_text(body, encoding="utf-8")
                with mock.patch.object(g0_trifecta, "LEG_CUT_CONFIG", cfg):
                    self.assert_refused(rel, "允許清單")

    def test_evidence_only_counts_for_read_only_data_on_private_data_leg(self):
        rel = self.compose()
        for m in ("sandbox", "egress_allowlist", "tool_allowlist", "human_in_the_loop"):
            with self.subTest(mitigation=m):
                self.assert_refused(rel, "僅適用於 read_only_data", mitigation=m, leg=None)
        # read_only_data 切的是 private_data：宣告切 external_comms 就不算
        self.assertEqual(len(self.findings(rel, leg="external_comms")), 1)
        self.assertEqual(self.findings(rel, leg=None), [])

    def test_unparseable_or_missing_target_is_refused(self):
        rel = self.compose()
        self.assert_refused(rel, "找不到唯一的 service", target="nope")
        (self.root / "bad.yaml").write_text("services: [\n", encoding="utf-8")
        self.assert_refused("bad.yaml", "無法解析")
        self.assert_refused("missing.yaml", "不存在")

    def test_windows_drive_path_is_not_mistaken_for_named_volume(self):
        # 頂層宣告了名為 C 的 volume：C:\\Users\\me 在 Windows 上仍是 bind mount，只能靠「反斜線無法驗證」擋下
        svc = {**GOOD_SERVICE, "volumes": ["C:\\Users\\me:/h"]}
        self.assert_refused(self.compose(svc, volumes={**GOOD_VOLUMES, "C": None}), "無法驗證")

    def test_anonymous_volume_and_tmpfs_are_allowed(self):
        svc = {**GOOD_SERVICE, "volumes": ["/scratch", {"type": "tmpfs", "target": "/tmp"}]}
        self.assertEqual(self.findings(self.compose(svc)), [])


class LegCutConfigTest(unittest.TestCase):
    EXT = {"deny_all_of": [["Bash"], ["WebFetch"]]}

    def problems(self, legs: dict) -> list[str]:
        return g0_trifecta.leg_cut_config_problems({"version": 1, "legs": legs})

    def test_container_isolation_section(self):
        ok = {"container_isolation": {"env_allowlist": ["GH_TOKEN"]}}
        self.assertEqual(self.problems({"external_comms": self.EXT, "private_data": ok}), [])
        self.assertEqual(self.problems({"private_data": {"container_isolation": {"env_allowlist": []}}}), [])
        for legs in ({"external_comms": {**self.EXT, **ok}},
                     {"private_data": {"container_isolation": {"env_allowlist": ["gh_token"]}}},
                     {"private_data": {"container_isolation": {"env_allowlist": ["A", "A"]}}},
                     {"private_data": {"container_isolation": {"env_allowlist": "GH_TOKEN"}}},
                     {"private_data": {"container_isolation": {"env_allowlist": ["A"], "extra": 1}}},
                     {"private_data": {"container_isolation": None}},
                     {"private_data": {}},
                     {"private_data": {"other": 1}}):
            with self.subTest(legs=legs):
                self.assertNotEqual(self.problems(legs), [])

    def test_claude_permission_still_cannot_cut_private_data(self):
        ev = [{"kind": "claude_permission", "ref": "settings.json", "rules": ["Bash", "Read"]}]
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "settings.json").write_text('{"permissions": {"deny": ["Bash", "Read"]}}', encoding="utf-8")
            ok, why = g0_trifecta.verify_mitigation("read_only_data", ev, pathlib.Path(d))
        self.assertFalse(ok)
        self.assertIn("無法以 claude_permission 證明", why)


class ThreatModelSchemaTest(unittest.TestCase):
    @staticmethod
    def evidence_branches() -> list[dict]:
        """schema 中 mitigation_evidence 項目的各種證據類型（以含 container_sandbox 的那組選項定位）。"""
        schema = json.loads((ROOT / "schemas/threat-model.schema.json").read_text(encoding="utf-8"))
        kind = lambda b: (b.get("properties") or {}).get("kind", {}).get("const") if isinstance(b, dict) else None
        stack = [schema]
        while stack:
            node = stack.pop()
            if isinstance(node, list) and any(kind(b) == "container_sandbox" for b in node):
                return node
            stack.extend(node.values() if isinstance(node, dict) else node if isinstance(node, list) else [])
        raise AssertionError("schema 找不到證據類型的選項")

    def errors(self, evidence: dict) -> list:
        from jsonschema import Draft202012Validator
        return list(Draft202012Validator({"anyOf": self.evidence_branches()}).iter_errors(evidence))

    def test_container_isolation_evidence_shape(self):
        good = {"kind": "container_isolation", "ref": "sandbox/compose.yaml", "target": "c-claude"}
        self.assertEqual(self.errors(good), [])
        self.assertEqual(self.errors({**good, "note": "隔離容器"}), [])
        for bad in ({k: v for k, v in good.items() if k != "target"}, {k: v for k, v in good.items() if k != "ref"},
                    {**good, "target": ""}, {**good, "rules": ["Bash"]}):
            with self.subTest(bad=bad):
                self.assertNotEqual(self.errors(bad), [])


if __name__ == "__main__":
    unittest.main()
