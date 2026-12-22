"""Tests for component version checks and safe binary-only upgrades."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

from agent_pack.pack import LocalConfig
from agent_pack.upgrade import (
    ComponentVersion,
    _ScopedAuthRedirectHandler,
    _bridge_venv_python,
    _github_headers,
    _upgrade_slack_connector,
    is_outdated,
    parse_semver,
    upgrade_instance,
    upgrade_slack_binary_from_archive,
)
from agent_pack.verify import _check_slack_native_binding

REPO_ROOT = Path(__file__).resolve().parents[1]


class UpgradeTests(unittest.TestCase):
    def test_semver_and_commit_comparison(self) -> None:
        self.assertEqual(parse_semver("acp-slack-adapter 0.18.4"), (0, 18, 4))
        self.assertTrue(is_outdated("0.15.20", "0.15.21"))
        self.assertFalse(is_outdated("0.15.21", "0.15.21"))
        self.assertFalse(is_outdated("0.18.4", "0.17.16"))
        self.assertTrue(is_outdated("0.1.34", "0.1.34", "dfba30c", "15e9bc4"))
        self.assertFalse(is_outdated("0.1.34", "0.1.34", "15e9bc4", "15e9bc4"))
        self.assertIsNone(is_outdated("0.1.34", None))

    def test_slack_binary_upgrade_verifies_sha256_backs_up_prev_and_preserves_personalization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            slack_home = Path(td) / "slack"
            (slack_home / "bin").mkdir(parents=True)
            (slack_home / "secrets").mkdir(parents=True)
            old_bin = slack_home / "bin" / "acp-slack-adapter"
            old_bin.write_bytes(b"OLD_BINARY_0_18_3")
            adapter_json = slack_home / "adapter.json"
            adapter_json.write_text('{"participation": "ambient"}', encoding="utf-8")
            secret_file = slack_home / "secrets" / "slack-token"
            secret_file.write_text("KEEP_SECRET", encoding="utf-8")

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("package/acp-slack-adapter", b"NEW_BINARY_0_18_4")
            archive_bytes = buf.getvalue()
            good_sha = hashlib.sha256(archive_bytes).hexdigest()

            with self.assertRaises(ValueError):
                upgrade_slack_binary_from_archive(
                    slack_home, archive_bytes, "0" * 64, is_zip=True, binary_name="acp-slack-adapter"
                )
            # Original binary untouched on checksum failure
            self.assertEqual(old_bin.read_bytes(), b"OLD_BINARY_0_18_3")

            dst = upgrade_slack_binary_from_archive(
                slack_home, archive_bytes, f"{good_sha}  acp-slack-adapter.zip\n", is_zip=True, binary_name="acp-slack-adapter"
            )
            self.assertEqual(dst.read_bytes(), b"NEW_BINARY_0_18_4")
            self.assertEqual((slack_home / "bin" / "acp-slack-adapter.prev").read_bytes(), b"OLD_BINARY_0_18_3")
            self.assertEqual(adapter_json.read_text(encoding="utf-8"), '{"participation": "ambient"}')
            self.assertEqual(secret_file.read_text(encoding="utf-8"), "KEEP_SECRET")

    def test_upgrade_dry_run_plans_without_mutating_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, slack_home, cfg_root = root / "ai", root / "vigil", root / "slack", root / "cfg"
            ai_home.mkdir()
            (vigil_home / "engine" / "bin").mkdir(parents=True)
            (slack_home / "bin").mkdir(parents=True)
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\nvigil_home = "{vigil_home}"\nslack_home = "{slack_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = false\n',
                encoding="utf-8",
            )

            def fake_fetch(url: str, _timeout: float) -> str:
                if "pyproject.toml" in url:
                    return 'version = "0.2.0"\n'
                if "commits/main" in url:
                    return json.dumps({"sha": "abcdef1234567890"})
                if "engine.py" in url:
                    return 'DEFAULT_VERSION = "0.15.22"\n'
                if "releases/latest" in url:
                    return json.dumps({"tag_name": "v0.19.0", "assets": []})
                raise RuntimeError(f"unexpected url {url}")

            report = upgrade_instance("nova", dry_run=True, config_root=cfg_root, fetcher=fake_fetch)
            self.assertTrue(report.ok)
            self.assertTrue(report.dry_run)
            self.assertEqual([s.component for s in report.steps], ["vigil", "agent-runtime", "slack-connector"])
            self.assertTrue(all(s.action == "skipped" for s in report.steps))

    def test_bridge_venv_python_resolves_uv_tool_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            venv_dir = root / "uv-tools" / "workiq-mcp-bridge"
            venv_bin = venv_dir / ("Scripts" if sys.platform == "win32" else "bin")
            venv_bin.mkdir(parents=True)
            venv_py = venv_bin / ("python.exe" if sys.platform == "win32" else "python")
            venv_py.write_text("#!/bin/sh\n", encoding="utf-8")
            target_exe = venv_bin / "workiq-mcp-bridge"
            target_exe.write_text("#!/bin/sh\n", encoding="utf-8")
            local_bin = root / "local-bin"
            local_bin.mkdir()
            link_exe = local_bin / "workiq-mcp-bridge"
            link_exe.symlink_to(target_exe)

            resolved_py = _bridge_venv_python(link_exe)
            self.assertEqual(resolved_py.resolve(), venv_py.resolve())

            # A standalone #!/bin/sh wrapper without a sibling venv python must NOT return /bin/sh
            standalone = local_bin / "standalone-bridge"
            standalone.write_text("#!/bin/sh\nexec python3 -m workiq_mcp_bridge\n", encoding="utf-8")
            self.assertFalse(_bridge_venv_python(standalone).is_file())

    def test_github_headers_only_attach_token_for_github_hosts(self) -> None:
        from unittest.mock import patch
        import urllib.request

        with patch.dict("os.environ", {"GITHUB_TOKEN": "ghp_dummy_token_for_test"}, clear=True):
            for allowed in (
                "https://api.github.com/repos/example/repo/releases/latest",
                "https://raw.githubusercontent.com/example/repo/main/pyproject.toml",
                "https://github.com/example/repo/releases/download/v1.0.0/asset.zip",
            ):
                self.assertEqual(_github_headers(allowed).get("Authorization"), "Bearer ghp_dummy_token_for_test")

            for denied in (
                "",
                "http://github.com/example/repo",
                "https://objects.githubusercontent.com/release-asset",
                "https://release-assets.githubusercontent.com/release-asset",
                "https://api.github.com.evil.example/repos/x/y",
                "https://evilgithub.com/repos/x/y",
                "https://api.github.com@evil.example/repos/x/y",
            ):
                self.assertNotIn("Authorization", _github_headers(denied), f"Token leaked for {denied!r}")

            # Redirect handler strips Authorization when leaving allowlisted HTTPS GitHub hosts
            handler = _ScopedAuthRedirectHandler()
            orig_url = "https://github.com/example/repo/releases/download/v1.0.0/asset.zip"
            orig_req = urllib.request.Request(orig_url, headers=_github_headers(orig_url), method="GET")
            off_host = handler.redirect_request(
                orig_req, None, 302, "Found", {}, "https://release-assets.githubusercontent.com/file.zip"
            )
            self.assertIsNotNone(off_host)
            assert off_host is not None
            self.assertIsNone(off_host.get_header("Authorization"))

            same_host = handler.redirect_request(
                orig_req, None, 302, "Found", {}, "https://api.github.com/repos/example/repo"
            )
            self.assertIsNotNone(same_host)
            assert same_host is not None
            self.assertEqual(same_host.get_header("Authorization"), "Bearer ghp_dummy_token_for_test")

    def _make_slack_local(self, root: Path) -> LocalConfig:
        return LocalConfig(
            slug="nova",
            instance_name="Nova",
            pack="packs/personal-assistant",
            repo_path=REPO_ROOT,
            agent_instance_home=root / "ai",
            vigil_home=root / "vigil",
            slack_home=root / "slack",
            owner_name="Alex",
            owner_email="alex@example.com",
            timezone="UTC",
        )

    def _make_slack_zip(self, content: bytes, binary_name: str = "acp-slack-adapter") -> tuple[bytes, str]:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(f"package/{binary_name}", content)
        raw = buf.getvalue()
        return raw, hashlib.sha256(raw).hexdigest()

    def test_slack_upgrade_native_manager_stops_before_swap_and_reregisters(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local = self._make_slack_local(root)
            assert local.slack_home is not None
            (local.slack_home / "bin").mkdir(parents=True)
            (local.slack_home / "native-manager").mkdir(parents=True)
            old_bin = local.slack_home / "bin" / "acp-slack-adapter"
            old_bin.write_bytes(b"OLD_BIN_0_18_4")
            (local.slack_home / "native-manager" / "enrollment.json").write_text(
                json.dumps({"service": {"manager": "launch_agent", "name": "acp-slack-adapter-test-uuid"}}),
                encoding="utf-8",
            )

            archive, sha = self._make_slack_zip(b"NEW_BIN_0_18_5")
            events: list[tuple[str, bytes]] = []

            def fake_run(cmd: list[str], **_kwargs):
                if "native-stop" in cmd:
                    events.append(("native-stop", old_bin.read_bytes()))
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"phase":"inactive"}', stderr="")
                if "native-start" in cmd:
                    events.append(("native-start", old_bin.read_bytes()))
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="acp-slack-adapter 0.18.5\n", stderr="")
                raise AssertionError(f"unexpected subprocess call: {cmd}")

            def fake_fetch(url: str, _t: float) -> str:
                if "releases/latest" in url:
                    return json.dumps({
                        "tag_name": "v0.18.5",
                        "assets": [
                            {"name": "acp-slack-adapter-aarch64-apple-darwin.zip", "browser_download_url": "https://example.test/bin.zip"},
                            {"name": "acp-slack-adapter-aarch64-apple-darwin.zip.sha256", "browser_download_url": "https://example.test/bin.zip.sha256"},
                        ],
                    })
                return f"{sha}  acp-slack-adapter-aarch64-apple-darwin.zip\n"

            v = ComponentVersion("slack-connector", "0.18.4", "0.18.5", "outdated", str(old_bin), "")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("aarch64-apple-darwin", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_run),
            ):
                res = _upgrade_slack_connector(local, v, "macos", 30.0, fake_fetch, lambda _u, _t: archive)

            self.assertEqual(res.action, "upgraded")
            self.assertEqual(res.after, "0.18.5")
            # native-stop ran BEFORE swap (saw OLD bytes); native-start ran AFTER swap (saw NEW bytes)
            self.assertEqual(events, [("native-stop", b"OLD_BIN_0_18_4"), ("native-start", b"NEW_BIN_0_18_5")])
            self.assertEqual((local.slack_home / "bin" / "acp-slack-adapter.prev").read_bytes(), b"OLD_BIN_0_18_4")

    def test_slack_upgrade_aborts_before_native_stop_on_sha_mismatch(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local = self._make_slack_local(root)
            assert local.slack_home is not None
            (local.slack_home / "bin").mkdir(parents=True)
            (local.slack_home / "native-manager").mkdir(parents=True)
            old_bin = local.slack_home / "bin" / "acp-slack-adapter"
            old_bin.write_bytes(b"OLD_BIN_0_18_4")
            (local.slack_home / "native-manager" / "enrollment.json").write_text(
                json.dumps({"service": {"manager": "systemd_user", "name": "acp-slack-adapter-test.service"}}),
                encoding="utf-8",
            )
            archive, _sha = self._make_slack_zip(b"NEW_BIN_0_18_5")

            def fake_fetch(url: str, _t: float) -> str:
                if "releases/latest" in url:
                    return json.dumps({
                        "tag_name": "v0.18.5",
                        "assets": [
                            {"name": "acp-slack-adapter-aarch64-apple-darwin.zip", "browser_download_url": "https://example.test/bin.zip"},
                            {"name": "acp-slack-adapter-aarch64-apple-darwin.zip.sha256", "browser_download_url": "https://example.test/bin.zip.sha256"},
                        ],
                    })
                return "0" * 64 + "  acp-slack-adapter.zip\n"

            v = ComponentVersion("slack-connector", "0.18.4", "0.18.5", "outdated", str(old_bin), "")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("aarch64-apple-darwin", ".zip")),
                patch("agent_pack.upgrade.subprocess.run") as mock_run,
            ):
                with self.assertRaises(ValueError):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fake_fetch, lambda _u, _t: archive)
                mock_run.assert_not_called()
            self.assertEqual(old_bin.read_bytes(), b"OLD_BIN_0_18_4")

    def test_slack_upgrade_recovers_when_already_drifted(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local = self._make_slack_local(root)
            assert local.slack_home is not None
            (local.slack_home / "bin").mkdir(parents=True)
            (local.slack_home / "native-manager").mkdir(parents=True)
            old_bin = local.slack_home / "bin" / "acp-slack-adapter"
            old_bin.write_bytes(b"DRIFTED_BIN")
            (local.slack_home / "native-manager" / "enrollment.json").write_text(
                json.dumps({"service": {"manager": "systemd_user", "name": "acp-slack-adapter-test.service"}}),
                encoding="utf-8",
            )
            archive, sha = self._make_slack_zip(b"FRESH_BIN_0_18_6")
            cmds: list[list[str]] = []

            def fake_run_recover(cmd: list[str], **_kwargs):
                cmds.append(cmd)
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Managed executable changed\n")
                if cmd[:3] == ["systemctl", "--user", "stop"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "native-start" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="acp-slack-adapter 0.18.6\n", stderr="")
                raise AssertionError(f"unexpected cmd: {cmd}")

            def fake_fetch(url: str, _t: float) -> str:
                if "releases/latest" in url:
                    return json.dumps({
                        "tag_name": "v0.18.6",
                        "assets": [
                            {"name": "acp-slack-adapter-x86_64-unknown-linux-gnu.zip", "browser_download_url": "https://example.test/bin.zip"},
                            {"name": "acp-slack-adapter-x86_64-unknown-linux-gnu.zip.sha256", "browser_download_url": "https://example.test/bin.zip.sha256"},
                        ],
                    })
                return f"{sha}  bin.zip\n"

            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_run_recover),
            ):
                res = _upgrade_slack_connector(local, v, "linux", 30.0, fake_fetch, lambda _u, _t: archive)
            self.assertEqual(res.action, "upgraded")
            self.assertIn(["systemctl", "--user", "stop", "acp-slack-adapter-test.service"], cmds)

    def test_slack_upgrade_fails_loud_when_native_start_not_ready(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local = self._make_slack_local(root)
            assert local.slack_home is not None
            (local.slack_home / "bin").mkdir(parents=True)
            (local.slack_home / "native-manager").mkdir(parents=True)
            old_bin = local.slack_home / "bin" / "acp-slack-adapter"
            old_bin.write_bytes(b"OLD_BIN_0_18_5")
            (local.slack_home / "native-manager" / "enrollment.json").write_text(
                json.dumps({"service": {"manager": "systemd_user", "name": "acp-slack-adapter-test.service"}}),
                encoding="utf-8",
            )
            archive, sha = self._make_slack_zip(b"FRESH_BIN_0_18_6")

            def fake_run_bad_start(cmd: list[str], **_kwargs):
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "native-start" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"starting_or_unknown"}', stderr="")
                raise AssertionError(f"unexpected cmd: {cmd}")

            def fake_fetch(url: str, _t: float) -> str:
                if "releases/latest" in url:
                    return json.dumps({
                        "tag_name": "v0.18.6",
                        "assets": [
                            {"name": "acp-slack-adapter-x86_64-unknown-linux-gnu.zip", "browser_download_url": "https://example.test/bin.zip"},
                            {"name": "acp-slack-adapter-x86_64-unknown-linux-gnu.zip.sha256", "browser_download_url": "https://example.test/bin.zip.sha256"},
                        ],
                    })
                return f"{sha}  bin.zip\n"

            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_run_bad_start),
            ):
                with self.assertRaisesRegex(RuntimeError, "starting_or_unknown"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fake_fetch, lambda _u, _t: archive)
            self.assertEqual((local.slack_home / "bin" / "acp-slack-adapter.prev").read_bytes(), b"OLD_BIN_0_18_5")

    def test_verify_detects_slack_native_binding_hash_mismatch_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local = self._make_slack_local(root)
            assert local.slack_home is not None
            (local.slack_home / "bin").mkdir(parents=True)
            bin_name = "acp-slack-adapter.exe" if sys.platform == "win32" else "acp-slack-adapter"
            exe = local.slack_home / "bin" / bin_name
            exe.write_bytes(b"CURRENT_BINARY")

            # Without native-manager enrollment, check is skipped (None)
            self.assertIsNone(_check_slack_native_binding(local))

            nm = local.slack_home / "native-manager"
            (nm / "requests").mkdir(parents=True)
            (nm / "enrollment.json").write_text('{"service":{"name":"svc"}}', encoding="utf-8")
            (nm / "active.json").write_text('{"request_id":"req-12345678"}', encoding="utf-8")
            good_sha = hashlib.sha256(b"CURRENT_BINARY").hexdigest()
            (nm / "requests" / "req-12345678.json").write_text(
                json.dumps({"binding": {"binary_sha256": good_sha}}),
                encoding="utf-8",
            )
            ok_res = _check_slack_native_binding(local)
            self.assertIsNotNone(ok_res)
            assert ok_res is not None
            self.assertTrue(ok_res.ok)

            # Replacing binary without updating native-manager triggers failure
            exe.write_bytes(b"DRIFTED_BINARY")
            bad_res = _check_slack_native_binding(local)
            self.assertIsNotNone(bad_res)
            assert bad_res is not None
            self.assertFalse(bad_res.ok)
            self.assertIn("Native launch installation changed", bad_res.detail)

            # Path traversal in active.json request_id is rejected
            (nm / "active.json").write_text('{"request_id":"../enrollment"}', encoding="utf-8")
            trav_res = _check_slack_native_binding(local)
            self.assertIsNotNone(trav_res)
            assert trav_res is not None
            self.assertFalse(trav_res.ok)
            self.assertIn("invalid request_id", trav_res.detail)


if __name__ == "__main__":
    unittest.main()
