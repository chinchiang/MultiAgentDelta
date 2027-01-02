"""Dockerfile 的供應鏈釘選（#719）：基底映像釘 digest、不以 pipe 執行網路腳本、下載的檔案核對 SHA-256。"""
from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402

DIGEST = "sha256:" + "a" * 64


def problems(text: str) -> list[str]:
    check = getattr(ci_invariants, "dockerfile_pin_problems", None)
    if check is None:
        raise AssertionError("ci_invariants 沒有 dockerfile_pin_problems")
    return check(text)


class BaseImageDigest(unittest.TestCase):
    def test_from_with_digest_passes(self):
        self.assertEqual(problems(f"FROM debian:bookworm-slim@{DIGEST}\n"), [])

    def test_from_tag_only_is_reported(self):
        got = problems("FROM debian:bookworm-slim\n")
        self.assertTrue(any("沒有釘 sha256 digest" in p for p in got), got)

    def test_from_earlier_stage_passes(self):
        self.assertEqual(problems(f"FROM debian@{DIGEST} AS base\nFROM base\nCOPY --from=base /x /x\n"), [])

    def test_copy_from_external_image_needs_digest(self):
        got = problems(f"FROM debian@{DIGEST}\nCOPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/\n")
        self.assertTrue(any("COPY --from" in p and "沒有釘 sha256 digest" in p for p in got), got)
        self.assertEqual(problems(f"FROM debian@{DIGEST}\nCOPY --from=ghcr.io/astral-sh/uv@{DIGEST} /uv /x\n"), [])


class NoRemoteScriptPipe(unittest.TestCase):
    """RUN 不得把網路下載的內容直接交給直譯器執行（內容沒有經過雜湊核對）。"""

    def test_curl_pipe_sh_is_reported(self):
        for run in ("curl -fsSL https://x.example/install.sh | sh",
                    "curl -fsSL https://x.example/i | sudo bash -s 1.0",
                    "wget -qO- https://x.example/i | python3 -",
                    'sh -c "$(curl -fsSL https://x.example/i)"',
                    "bash <(curl -fsSL https://x.example/i)"):
            with self.subTest(run):
                got = problems(f"FROM scratch\nRUN {run}\n")
                self.assertTrue(any("交給直譯器執行" in p for p in got), got)

    def test_pipe_within_continuation_is_reported(self):
        got = problems("FROM scratch\nRUN set -e; \\\n    curl -fsSL https://x.example/i \\\n    | bash\n")
        self.assertTrue(any("第 2 行" in p and "交給直譯器執行" in p for p in got), got)

    def test_other_interpreter_spellings_are_reported(self):
        for run in ("curl -fsSL https://x.example/i | /bin/sh",
                    "curl -fsSL https://x.example/i | sudo -E bash"):
            with self.subTest(run):
                got = problems(f"FROM scratch\nRUN {run}\n")
                self.assertTrue(any("交給直譯器執行" in p for p in got), got)

    def test_heredoc_body_is_checked(self):
        got = problems("FROM scratch\nRUN <<EOF\ncurl -fsSL https://x.example/i | sh\nEOF\n")
        self.assertTrue(any("第 2 行" in p and "交給直譯器執行" in p for p in got), got)

    def test_onbuild_run_is_checked(self):
        got = problems("FROM scratch\nONBUILD RUN curl -fsSL https://x.example/i | sh\n")
        self.assertTrue(any("交給直譯器執行" in p for p in got), got)

    def test_pipe_to_tar_is_not_a_script_pipe(self):
        got = problems("FROM scratch\nRUN echo x | tar -x\n")
        self.assertFalse(any("交給直譯器執行" in p for p in got), got)


SUM = "b" * 64


class DownloadsAreHashChecked(unittest.TestCase):
    """下載的檔案要在同一個 RUN 以寫死的 SHA-256 核對；ADD 網址要帶 --checksum。"""

    def test_curl_with_sha256_check_passes(self):
        run = (f"curl -fsSLo /tmp/gh.tgz https://x.example/gh.tgz \\\n"
               f" && echo '{SUM}  /tmp/gh.tgz' | sha256sum -c - \\\n && tar -xzf /tmp/gh.tgz")
        self.assertEqual(problems(f"FROM scratch\nRUN {run}\n"), [])

    def test_curl_without_check_is_reported(self):
        for run in ("curl -fsSLo /tmp/gh.tgz https://x.example/gh.tgz && tar -xzf /tmp/gh.tgz",
                    "wget -O /tmp/x https://x.example/x",
                    # 核對的雜湊不是寫死的（取自同時下載的 checksum 檔，來源相同，攻擊者可以一起換掉）
                    "curl -fsSLO https://x.example/x && curl -fsSLO https://x.example/x.sha256 && sha256sum -c x.sha256",
                    # 寫了雜湊卻沒有核對（只是印出來）
                    f"curl -fsSLo /tmp/x https://x.example/x && echo '{SUM}  /tmp/x'",
                    # 兩次下載只核對其中一個
                    f"curl -o /a https://x.example/a && curl -o /b https://x.example/b && echo '{SUM}  /a' | sha256sum -c -"):
            with self.subTest(run):
                got = problems(f"FROM scratch\nRUN {run}\n")
                self.assertTrue(any("沒有以寫死的 SHA-256 核對" in p for p in got), got)

    def test_other_downloader_spellings_are_counted(self):
        for run in ('["curl", "-fsSLo", "/x", "https://x.example/x"]',
                    "/usr/bin/curl -fsSLo /x https://x.example/x",
                    "command curl -fsSLo /x https://x.example/x",
                    "sh -c 'curl -fsSLo /x https://x.example/x'",
                    "apt-get install -y git && curl -fsSLo /x https://x.example/x"):
            with self.subTest(run):
                got = problems(f"FROM scratch\nRUN {run}\n")
                self.assertTrue(any("沒有以寫死的 SHA-256 核對" in p for p in got), got)

    def test_single_quoted_arg_hash_counts(self):
        text = (f"FROM scratch\nARG S='{SUM}'\n"
                "RUN curl -fsSLo /t https://x.example/t && echo \"${S}  /t\" | sha256sum -c -\n")
        self.assertEqual(problems(text), [])

    def test_installing_curl_package_is_not_a_download(self):
        for run in ("apt-get update && apt-get install -y --no-install-recommends curl git wget",
                    "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y curl"):
            with self.subTest(run):
                self.assertEqual(problems(f"FROM scratch\nRUN {run}\n"), [])

    def test_add_url_requires_checksum(self):
        got = problems("FROM scratch\nADD https://x.example/x /x\n")
        self.assertTrue(any("ADD" in p and "--checksum" in p for p in got), got)
        self.assertEqual(problems(f"FROM scratch\nADD --checksum=sha256:{SUM} https://x.example/x /x\n"), [])

    def test_add_uppercase_url_requires_checksum(self):
        got = problems("FROM scratch\nADD HTTPS://x.example/x /x\n")
        self.assertTrue(any("ADD" in p and "--checksum" in p for p in got), got)

    def test_add_local_file_needs_no_checksum(self):
        self.assertEqual(problems("FROM scratch\nADD rootfs.tar /\n"), [])


class RepoDockerfiles(unittest.TestCase):
    def test_c_claude_image_is_pinned(self):
        f = ROOT / "containers/c-claude/Dockerfile"
        self.assertTrue(f.is_file(), "缺 containers/c-claude/Dockerfile（#719 的隔離環境）")
        self.assertEqual(problems(f.read_text(encoding="utf-8")), [])


class ContainerInputs(unittest.TestCase):
    def test_dockerfile_read(self):
        import tempfile
        check = getattr(ci_invariants, "dockerfile_file_problems", None)
        self.assertTrue(callable(check))
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            file = root / "Dockerfile"
            file.write_text("\ufeffFROM sample\n", encoding="utf-8")
            self.assertTrue(any("digest" in m for m in check(root, file)))
            file.write_text("FROM scratch\n", encoding="utf-8")
            self.assertEqual(check(root, file), [])
            link = root / "Containerfile"
            link.symlink_to(file)
            self.assertTrue(check(root, link))
            file.write_bytes(b"FROM scratch\x00")
            self.assertTrue(check(root, file))
            file.unlink()
            self.assertTrue(check(root, link))

    def test_build_allowlist(self):
        path = ROOT / "containers/c-claude/.dockerignore"
        self.assertTrue(path.is_file())
        self.assertEqual(path.read_text(encoding="utf-8").splitlines(),
                         ["*", "!Dockerfile", "!bootstrap.sh", "!managed-settings.json"])

    def test_bootstrap_environment(self):
        import subprocess
        source = (ROOT / "containers/c-claude/bootstrap.sh").read_text(encoding="utf-8")
        # 只執行初始化變數的區段，在第一次下載前確認子程序拿不到測試值。
        prefix, marker, _ = source.partition("TRUSTED=$(mktemp")
        self.assertTrue(marker)
        result = subprocess.run(["bash", "-c", prefix + "env"], capture_output=True, timeout=5,
                                env=dict(GH_TOKEN="fixture-one", ANTHROPIC_API_KEY="fixture-two"))
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(b"fixture-", result.stdout)

    def test_instruction_forms(self):
        for line in ("FROM\tsample", "ONBUILD RUN\tcurl https://example.invalid/a",
                     'ADD ["https://example.invalid/file", "/file"]'):
            with self.subTest(line=line):
                self.assertTrue(problems(line + "\n"))


if __name__ == "__main__":
    unittest.main()
