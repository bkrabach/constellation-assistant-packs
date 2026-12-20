"""Tests for single-command idempotent `agent-pack bootstrap` against real apply/verify APIs."""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from click.testing import CliRunner

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agent_pack import bootstrap as bs  # noqa: E402
from agent_pack.cli import main as cli_main  # noqa: E402
from agent_pack.pack import load_local_config  # noqa: E402


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_tar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _real_instance_envelope(name: str = "Nova") -> dict:
    return {
        "revision": 1,
        "config": {
            "schema_version": 1,
            "instance_id": "test-instance-id",
            "name": name,
            "purpose": "",
            "instructions": "",
            "owner": {"name": "Alex", "email": "alex@example.com"},
            "setup_complete": False,
            "enabled": False,
            "server": {"bind": "127.0.0.1", "port": 0},
            "backend": None,
            "limits": {},
            "tool_connections": [],
        },
    }


class BootstrapUnitTests(unittest.TestCase):
    def test_verify_sha256_and_release_url_guards(self) -> None:
        payload = b"constellation-binary"
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual(bs._verify_sha256(payload, f"{digest}  archive.zip\n", "archive.zip"), digest)
        with self.assertRaises(ValueError):
            bs._verify_sha256(payload, f"{'0' * 64}  archive.zip\n", "archive.zip")
        with self.assertRaises(ValueError):
            bs._verify_sha256(payload, "not-a-hash", "archive.zip")
        with self.assertRaises(ValueError):
            bs._validate_release_url("https://evil.example/a.zip", bs.AGENT_INSTANCE_REPO)
        self.assertTrue(
            bs._validate_release_url(
                f"https://github.com/{bs.AGENT_INSTANCE_REPO}/releases/download/v1/a.zip",
                bs.AGENT_INSTANCE_REPO,
            ).startswith("https://github.com/")
        )

    def test_safe_extract_rejects_zip_slip_and_tar_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evil_zip = root / "evil.zip"
            evil_zip.write_bytes(_make_zip_bytes({"../../escape.txt": b"nope"}))
            with self.assertRaises(RuntimeError):
                bs._safe_extract_archive(evil_zip, root / "out1")

            evil_tar = root / "evil.tar.gz"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                sym = tarfile.TarInfo("link")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "/etc/passwd"
                tf.addfile(sym)
            evil_tar.write_bytes(buf.getvalue())
            with self.assertRaises(RuntimeError):
                bs._safe_extract_archive(evil_tar, root / "out2")

    def test_dry_run_makes_zero_filesystem_changes_and_emits_json(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_root, inst_home, vigil_home, slack_home = root / "cfg", root / "inst", root / "vigil", root / "slack"
            res = runner.invoke(
                cli_main,
                [
                    "bootstrap",
                    "--name", "Nova",
                    "--pack", "packs/google-workspace",
                    "--owner-name", "Alex",
                    "--owner-email", "alex@example.com",
                    "--timezone", "America/Los_Angeles",
                    "--repo", str(REPO_ROOT),
                    "--config-root", str(cfg_root),
                    "--agent-instance-home", str(inst_home),
                    "--vigil-home", str(vigil_home),
                    "--slack-home", str(slack_home),
                    "--slack-tls",
                    "--dry-run",
                    "--json",
                ],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            data = json.loads(res.output)
            self.assertTrue(data["ok"])
            self.assertTrue(data["dry_run"])
            self.assertEqual([s["status"] for s in data["steps"]], ["planned"] * 7)
            self.assertFalse(cfg_root.exists())
            self.assertFalse(inst_home.exists())

    def test_full_bootstrap_against_real_apply_and_verify_plus_idempotency_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_root, inst_home, vigil_home, slack_home = root / "cfg", root / "inst", root / "vigil", root / "slack"

            triple = bs._target_triple("linux")
            inst_zip = _make_zip_bytes({"agent-instance": b"#!/bin/sh\nexit 1\n"})
            inst_sha = hashlib.sha256(inst_zip).hexdigest()
            slack_tar = _make_tar_bytes({"bin/acp-slack-adapter": b"#!/bin/sh\nexit 1\n"})
            slack_sha = hashlib.sha256(slack_tar).hexdigest()

            inst_asset = f"agent-instance-consumer-{triple}.zip"
            slack_asset = f"acp-slack-adapter-0.18.6-{triple}.tar.gz"
            inst_dl = f"https://github.com/{bs.AGENT_INSTANCE_REPO}/releases/download/v0.22.23/{inst_asset}"
            slack_dl = f"https://github.com/{bs.SLACK_REPO}/releases/download/v0.18.6/{slack_asset}"

            text_map = {
                f"https://api.github.com/repos/{bs.AGENT_INSTANCE_REPO}/releases/latest": json.dumps({
                    "tag_name": "v0.22.23",
                    "assets": [
                        {"name": inst_asset, "browser_download_url": inst_dl},
                        {"name": inst_asset + ".sha256", "browser_download_url": inst_dl + ".sha256"},
                    ],
                }),
                inst_dl + ".sha256": f"{inst_sha}  {inst_asset}\n",
                f"https://api.github.com/repos/{bs.SLACK_REPO}/releases/latest": json.dumps({
                    "tag_name": "v0.18.6",
                    "assets": [
                        {"name": slack_asset, "browser_download_url": slack_dl},
                        {"name": slack_asset + ".sha256", "browser_download_url": slack_dl + ".sha256"},
                    ],
                }),
                slack_dl + ".sha256": f"{slack_sha}  {slack_asset}\n",
            }
            bytes_map = {inst_dl: inst_zip, slack_dl: slack_tar}

            fail_engine_once = {"fail": True}

            def fake_runner(cmd, **kwargs):
                cmd_list = [str(x) for x in cmd]
                if len(cmd_list) >= 2 and cmd_list[1] == "setup":
                    (inst_home / "bin").mkdir(parents=True, exist_ok=True)
                    (inst_home / "workspace").mkdir(parents=True, exist_ok=True)
                    (inst_home / "secrets").mkdir(parents=True, exist_ok=True)
                    (inst_home / "bin" / "agent-instance").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                    os.chmod(inst_home / "bin" / "agent-instance", 0o755)
                    (inst_home / "config.json").write_text(json.dumps(_real_instance_envelope("Nova \U0001f916")), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="ok", stderr="")
                if "api" in cmd_list and "GET" in cmd_list and "/api/v1/config" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="offline")
                if "venv" in cmd_list:
                    vdir = Path(cmd_list[-1])
                    (vdir / "bin").mkdir(parents=True, exist_ok=True)
                    (vdir / "bin" / "python").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    (vdir / "bin" / "vigil").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                    os.chmod(vdir / "bin" / "vigil", 0o755)
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="", stderr="")
                if "pip" in cmd_list and "install" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="", stderr="")
                if "init" in cmd_list and "vigil" in cmd_list[0]:
                    (vigil_home / "vigil.toml").write_text('name = "Nova"\n', encoding="utf-8")
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="", stderr="")
                if "engine" in cmd_list and "install" in cmd_list:
                    if fail_engine_once["fail"]:
                        fail_engine_once["fail"] = False
                        return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="network glitch")
                    (vigil_home / "engine" / "bin").mkdir(parents=True, exist_ok=True)
                    (vigil_home / "engine" / "home").mkdir(parents=True, exist_ok=True)
                    (vigil_home / "engine" / "bin" / "agent-runtime").write_text("#!/bin/sh\n", encoding="utf-8")
                    (vigil_home / "engine" / "home" / "runtime.json").write_text("{}", encoding="utf-8")
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="", stderr="")
                if "native-setup" in cmd_list:
                    (slack_home / "bin").mkdir(parents=True, exist_ok=True)
                    (slack_home / "bin" / "acp-slack-adapter").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                    os.chmod(slack_home / "bin" / "acp-slack-adapter", 0o755)
                    (slack_home / "adapter.json").write_text(
                        json.dumps({
                            "label": "Slack connection",
                            "acp": {"command": "", "args": [], "cwd": ""},
                            "context": {"enabled": False},
                            "server": {"web_transport": "https" if "--tls" in cmd_list else "local_http"},
                        }),
                        encoding="utf-8",
                    )
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="{}", stderr="")
                if "config" in cmd_list and "set" in cmd_list and "--offline" in cmd_list:
                    src = Path(cmd_list[cmd_list.index("--file") + 1])
                    (slack_home / "adapter.json").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="{}", stderr="")
                raise AssertionError(f"Unexpected subprocess: {cmd_list}")

            # 1. First run fails during vigil engine install (also tests astral Unicode name in local.toml!)
            r_partial = bs.bootstrap_assistant(
                name="Nova \U0001f916",
                slug="nova",
                pack="packs/personal-assistant",
                owner_name="Alex",
                owner_email="alex@example.com",
                timezone="America/Los_Angeles",
                repo_path=REPO_ROOT,
                config_root=cfg_root,
                agent_instance_home=inst_home,
                vigil_home=vigil_home,
                slack_home=slack_home,
                enable_slack=True,
                manage_services=False,
                platform_override="linux",
                text_fetcher=lambda u, _t: text_map[u],
                bytes_fetcher=lambda u, _t: bytes_map[u],
                runner=fake_runner,
            )
            self.assertFalse(r_partial.ok)
            self.assertEqual(r_partial.steps[-1].name, "vigil")
            self.assertEqual(r_partial.steps[-1].status, "failed")
            # Confirm astral Unicode TOML parses cleanly
            loaded = load_local_config(cfg_root / "nova" / "local.toml")
            self.assertEqual(loaded.instance_name, "Nova \U0001f916")

            # 2. Resume run (passing DIFFERENT homes on CLI -> preserved local.toml MUST win!)
            #    Runs against REAL apply_instance() and REAL verify_instance()!
            r_resumed = bs.bootstrap_assistant(
                name="Ignored",
                slug="nova",
                pack="packs/microsoft",
                repo_path=REPO_ROOT,
                config_root=cfg_root,
                agent_instance_home=root / "wrong-inst",
                vigil_home=root / "wrong-vigil",
                slack_home=root / "wrong-slack",
                enable_slack=True,
                manage_services=False,
                platform_override="linux",
                text_fetcher=lambda u, _t: text_map[u],
                bytes_fetcher=lambda u, _t: bytes_map[u],
                runner=fake_runner,
            )
            self.assertTrue(r_resumed.ok, r_resumed.to_dict())
            self.assertEqual(r_resumed.agent_instance_home, str(inst_home))
            self.assertEqual(r_resumed.vigil_home, str(vigil_home))
            self.assertFalse((root / "wrong-inst").exists())
            by_name = {s.name: s.status for s in r_resumed.steps}
            self.assertEqual(by_name["vigil"], "installed")  # resumed missing agent-runtime!
            self.assertEqual(by_name["apply_pack"], "configured")
            self.assertEqual(by_name["verify"], "configured")
            self.assertTrue(any("engine init" in s and "serve" in s and "service install" not in s for s in r_resumed.next_steps))

            # Verify REAL Agent Instance {revision, config} envelope has zero bogus top-level keys!
            inst_env = json.loads((inst_home / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(set(inst_env.keys()), {"revision", "config"})
            backend = inst_env["config"]["backend"]
            self.assertEqual(set(backend.keys()), {"command", "args", "env", "secret_env", "working_directory", "allowed_working_roots"})
            self.assertEqual(backend["command"], str(vigil_home / "venv" / "bin" / "vigil"))
            self.assertTrue(inst_env["config"]["setup_complete"])
            self.assertTrue(bool(inst_env["config"]["instructions"]))  # real apply_instance rendered instructions!

            # 3. Requesting --slack-tls against existing local_http installation fails cleanly!
            r_tls_mismatch = bs.bootstrap_assistant(
                name="Nova",
                slug="nova",
                repo_path=REPO_ROOT,
                config_root=cfg_root,
                enable_slack=True,
                slack_tls=True,
                manage_services=False,
                platform_override="linux",
                text_fetcher=lambda u, _t: (_ for _ in ()).throw(AssertionError("no fetch")),
                bytes_fetcher=lambda u, _t: (_ for _ in ()).throw(AssertionError("no dl")),
                runner=fake_runner,
            )
            self.assertFalse(r_tls_mismatch.ok)
            self.assertEqual(r_tls_mismatch.steps[-1].name, "slack_connector")
            self.assertIn("web_transport='local_http'", r_tls_mismatch.steps[-1].detail)

    def test_live_daemon_rejection_and_retry_failure_refuse_disk_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inst_home = root / "inst"
            vigil_home = root / "vigil"
            (inst_home / "bin").mkdir(parents=True)
            (inst_home / "bin" / "agent-instance").write_text("#!/bin/sh\n", encoding="utf-8")
            orig = json.dumps(_real_instance_envelope("Nova"), indent=2) + "\n"
            (inst_home / "config.json").write_text(orig, encoding="utf-8")

            # Case 1: Live GET succeeds, live PUT rejected -> must refuse disk overwrite.
            def rejecting_runner(cmd, **kwargs):
                cmd_list = [str(x) for x in cmd]
                if "api" in cmd_list and "GET" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 0, stdout=orig, stderr="")
                if "api" in cmd_list and "PUT" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="validation failed")
                raise AssertionError(cmd_list)

            with self.assertRaises(RuntimeError) as ctx:
                bs._wire_instance_to_vigil(inst_home, vigil_home, "linux", rejecting_runner)
            self.assertIn("refusing disk overwrite", str(ctx.exception))
            self.assertEqual((inst_home / "config.json").read_text(encoding="utf-8"), orig)

            # Case 2 (Astra regression): GET #1 ok -> PUT #1 409 conflict -> GET #2 fails -> MUST abort, NEVER touch disk!
            calls = {"get": 0}

            def conflict_then_drop_runner(cmd, **kwargs):
                cmd_list = [str(x) for x in cmd]
                if "api" in cmd_list and "GET" in cmd_list:
                    calls["get"] += 1
                    if calls["get"] == 1:
                        return subprocess.CompletedProcess(cmd_list, 0, stdout=orig, stderr="")
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="connection refused")
                if "api" in cmd_list and "PUT" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="409 revision conflict")
                raise AssertionError(cmd_list)

            with self.assertRaises(RuntimeError) as ctx2:
                bs._wire_instance_to_vigil(inst_home, vigil_home, "linux", conflict_then_drop_runner)
            self.assertIn("refusing disk overwrite", str(ctx2.exception))
            self.assertEqual((inst_home / "config.json").read_text(encoding="utf-8"), orig)

            # Case 3 (Fable regression): GET #1 times out -> MUST abort, NEVER overwrite disk!
            def timeout_runner(cmd, **kwargs):
                raise subprocess.TimeoutExpired(cmd, 15)

            with self.assertRaises(RuntimeError) as ctx3:
                bs._wire_instance_to_vigil(inst_home, vigil_home, "linux", timeout_runner)
            self.assertIn("timed out", str(ctx3.exception))
            self.assertEqual((inst_home / "config.json").read_text(encoding="utf-8"), orig)

    def test_wire_slack_falls_over_to_live_api_when_connector_running(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            slack_home, inst_home = root / "slack", root / "inst"
            (slack_home / "bin").mkdir(parents=True)
            (slack_home / "bin" / "acp-slack-adapter").write_text("#!/bin/sh\n", encoding="utf-8")
            # Disk has stale rev 3 with participation="mentions"; live daemon has rev 4 with participation="ambient".
            (slack_home / "adapter.json").write_text(
                json.dumps({
                    "revision": 3,
                    "label": "Slack connection",
                    "participation": "mentions",
                    "acp": {"command": "", "args": [], "cwd": ""},
                    "context": {"enabled": False},
                }),
                encoding="utf-8",
            )
            put_bodies = []

            def live_slack_runner(cmd, **kwargs):
                cmd_list = [str(x) for x in cmd]
                if "config" in cmd_list and "--offline" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="Stop the service before an offline configuration change.")
                if "api" in cmd_list and "GET" in cmd_list and "config" in cmd_list:
                    return subprocess.CompletedProcess(
                        cmd_list, 0,
                        stdout=json.dumps({
                            "revision": 4,
                            "label": "Slack connection",
                            "participation": "ambient",
                            "setup_complete": True,
                            "acp": {"command": "", "args": [], "cwd": ""},
                            "context": {"enabled": False},
                        }),
                        stderr="",
                    )
                if "api" in cmd_list and "PUT" in cmd_list:
                    body_path = Path(cmd_list[cmd_list.index("--body-file") + 1])
                    put_bodies.append(json.loads(body_path.read_text(encoding="utf-8")))
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="{}", stderr="")
                raise AssertionError(cmd_list)

            res = bs._wire_slack_to_instance(slack_home, inst_home, "Nova", "linux", live_slack_runner)
            self.assertIn("live API", res)
            self.assertEqual(len(put_bodies), 1)
            self.assertEqual(set(put_bodies[0].keys()), {"expected_revision", "config"})
            self.assertEqual(put_bodies[0]["expected_revision"], 4)
            # Live-only settings MUST survive (no stale-disk overwrite)!
            self.assertEqual(put_bodies[0]["config"]["participation"], "ambient")
            self.assertTrue(put_bodies[0]["config"]["setup_complete"])
            self.assertTrue(put_bodies[0]["config"]["context"]["enabled"])

            # If live GET fails, PUT must be refused (fail closed, never send stale disk config).
            put_attempted = {"flag": False}

            def fail_get_runner(cmd, **kwargs):
                cmd_list = [str(x) for x in cmd]
                if "config" in cmd_list and "--offline" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="Stop the service before an offline configuration change.")
                if "api" in cmd_list and "GET" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="auth error")
                if "api" in cmd_list and "PUT" in cmd_list:
                    put_attempted["flag"] = True
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="{}", stderr="")
                raise AssertionError(cmd_list)

            with self.assertRaises(RuntimeError) as ctx:
                bs._wire_slack_to_instance(slack_home, inst_home, "Nova", "linux", fail_get_runner)
            self.assertIn("refusing stale PUT", str(ctx.exception))
            self.assertFalse(put_attempted["flag"])

            # Boolean revision must also refuse the PUT (Python bool is a subclass of int).
            def bool_rev_runner(cmd, **kwargs):
                cmd_list = [str(x) for x in cmd]
                if "config" in cmd_list and "--offline" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 1, stdout="", stderr="Stop the service before an offline configuration change.")
                if "api" in cmd_list and "GET" in cmd_list:
                    return subprocess.CompletedProcess(cmd_list, 0, stdout=json.dumps({"revision": True}), stderr="")
                if "api" in cmd_list and "PUT" in cmd_list:
                    put_attempted["flag"] = True
                    return subprocess.CompletedProcess(cmd_list, 0, stdout="{}", stderr="")
                raise AssertionError(cmd_list)

            with self.assertRaises(RuntimeError) as ctx_bool:
                bs._wire_slack_to_instance(slack_home, inst_home, "Nova", "linux", bool_rev_runner)
            self.assertIn("missing integer 'revision'", str(ctx_bool.exception))
            self.assertFalse(put_attempted["flag"])

    def test_bootstrap_fails_closed_on_sha256_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            triple = bs._target_triple("linux")
            inst_asset = f"agent-instance-consumer-{triple}.zip"
            dl_url = f"https://github.com/{bs.AGENT_INSTANCE_REPO}/releases/download/v0.22.23/{inst_asset}"
            text_map = {
                f"https://api.github.com/repos/{bs.AGENT_INSTANCE_REPO}/releases/latest": json.dumps({
                    "tag_name": "v0.22.23",
                    "assets": [
                        {"name": inst_asset, "browser_download_url": dl_url},
                        {"name": inst_asset + ".sha256", "browser_download_url": dl_url + ".sha256"},
                    ],
                }),
                dl_url + ".sha256": f"{'f' * 64}  {inst_asset}\n",
            }
            r = bs.bootstrap_assistant(
                name="BadHash",
                pack="packs/personal-assistant",
                repo_path=REPO_ROOT,
                config_root=root / "cfg",
                agent_instance_home=root / "inst",
                vigil_home=root / "vigil",
                enable_slack=False,
                manage_services=False,
                platform_override="linux",
                text_fetcher=lambda u, _t: text_map[u],
                bytes_fetcher=lambda _u, _t: b"tampered-bytes",
            )
            self.assertFalse(r.ok)
            self.assertEqual(r.steps[-1].name, "agent_instance")
            self.assertIn("SHA-256 mismatch", r.steps[-1].detail)


if __name__ == "__main__":
    unittest.main()
