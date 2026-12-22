"""Tests for component version checks and safe binary-only upgrades."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
import zipfile

from agent_pack.pack import LocalConfig
from agent_pack.upgrade import (
    ComponentVersion,
    _ScopedAuthRedirectHandler,
    _bridge_venv_python,
    _can_force_stop_drifted_service,
    _github_headers,
    _is_file_lock_available,
    _upgrade_slack_connector,
    is_outdated,
    parse_semver,
    read_slack_native_pinned_sha,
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

    def _setup_native_slack(
        self,
        slack_home: Path,
        *,
        bin_bytes: bytes,
        pinned_bytes: bytes | None = None,
        manager: str = "launch_agent",
        svc_name: str = "acp-slack-adapter-test-uuid",
        binary_name: str = "acp-slack-adapter",
        req_id: str | None = None,
    ) -> Path:
        req_id = req_id or str(uuid.uuid4())
        (slack_home / "bin").mkdir(parents=True, exist_ok=True)
        nm = slack_home / "native-manager"
        (nm / "requests").mkdir(parents=True, exist_ok=True)
        exe = slack_home / "bin" / binary_name
        exe.write_bytes(bin_bytes)
        (nm / "enrollment.json").write_text(
            json.dumps({"service": {"manager": manager, "name": svc_name}}),
            encoding="utf-8",
        )
        (nm / "active.json").write_text(json.dumps({"request_id": req_id}), encoding="utf-8")
        pinned_sha = hashlib.sha256(bin_bytes if pinned_bytes is None else pinned_bytes).hexdigest()
        (nm / "requests" / f"{req_id}.json").write_text(
            json.dumps({"binding": {"binary_sha256": pinned_sha}}),
            encoding="utf-8",
        )
        return exe

    def _slack_release_fetcher(self, triple: str, sha: str, tag: str = "v0.18.6", ext: str = ".zip"):
        def fake_fetch(url: str, _t: float) -> str:
            if "releases/latest" in url:
                return json.dumps({
                    "tag_name": tag,
                    "assets": [
                        {"name": f"acp-slack-adapter-{triple}{ext}", "browser_download_url": "https://example.test/bin"},
                        {"name": f"acp-slack-adapter-{triple}{ext}.sha256", "browser_download_url": "https://example.test/bin.sha256"},
                    ],
                })
            return f"{sha}  acp-slack-adapter-{triple}{ext}\n"
        return fake_fetch

    def test_slack_upgrade_native_manager_stops_before_swap_and_reregisters(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN_0_18_4")
            archive, sha = self._make_slack_zip(b"NEW_BIN_0_18_5")
            events: list[tuple[str, bytes]] = []

            def fake_run(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    events.append(("native-stop", old_bin.read_bytes()))
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                if "native-start" in cmd:
                    events.append(("native-start", old_bin.read_bytes()))
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="acp-slack-adapter 0.18.5\n", stderr="")
                raise AssertionError(f"unexpected subprocess call: {cmd}")

            v = ComponentVersion("slack-connector", "0.18.4", "0.18.5", "outdated", str(old_bin), "")
            fetch = self._slack_release_fetcher("aarch64-apple-darwin", sha, tag="v0.18.5")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("aarch64-apple-darwin", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_run),
            ):
                res = _upgrade_slack_connector(local, v, "macos", 30.0, fetch, lambda _u, _t: archive)
                # Repeating with identical bytes preserves original .prev
                _upgrade_slack_connector(local, v, "macos", 30.0, fetch, lambda _u, _t: archive)

            self.assertEqual(res.action, "upgraded")
            self.assertEqual(res.after, "0.18.5")
            self.assertEqual(events[:2], [("native-stop", b"OLD_BIN_0_18_4"), ("native-start", b"NEW_BIN_0_18_5")])
            self.assertEqual((local.slack_home / "bin" / "acp-slack-adapter.prev").read_bytes(), b"OLD_BIN_0_18_4")

    def test_slack_upgrade_aborts_on_sha_mismatch_malformed_enrollment_and_non_inactive_stop(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local = self._make_slack_local(root)
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN_0_18_4", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            archive, sha = self._make_slack_zip(b"NEW_BIN_0_18_5")
            v = ComponentVersion("slack-connector", "0.18.4", "0.18.5", "outdated", str(old_bin), "")

            # 1. SHA mismatch aborts before any subprocess call
            bad_fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", "0" * 64, tag="v0.18.5")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run") as mock_run,
            ):
                with self.assertRaises(ValueError):
                    _upgrade_slack_connector(local, v, "linux", 30.0, bad_fetch, lambda _u, _t: archive)
                mock_run.assert_not_called()

            # 2. Zero-exit native-stop with state='unknown' or 'refused' aborts before swap (no force-stop)
            good_fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.5")
            for bad_state in ("unknown", "refused"):
                def fake_bad_stop(cmd: list[str], _st=bad_state, **_kwargs):
                    if "native-status" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                    if "native-stop" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"state": _st}), stderr="")
                    raise AssertionError(f"must not proceed past non-inactive stop: {cmd}")

                with (
                    patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                    patch("agent_pack.upgrade.subprocess.run", side_effect=fake_bad_stop),
                ):
                    with self.assertRaisesRegex(RuntimeError, bad_state):
                        _upgrade_slack_connector(local, v, "linux", 30.0, good_fetch, lambda _u, _t: archive)
                self.assertEqual(old_bin.read_bytes(), b"OLD_BIN_0_18_4")

            # 3. Non-zero native-stop WITHOUT drift (e.g., concurrent update worker) aborts without OS force-stop
            def fake_busy_stop(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Native update worker is active")
                raise AssertionError(f"must not force-stop non-drifted install: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_busy_stop),
            ):
                with self.assertRaisesRegex(RuntimeError, "Native update worker is active"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, good_fetch, lambda _u, _t: archive)

            # 4. Malformed enrollment.json fails closed instead of taking legacy swap path
            (local.slack_home / "native-manager" / "enrollment.json").write_text("{broken json", encoding="utf-8")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run") as mock_run,
            ):
                with self.assertRaisesRegex(RuntimeError, "Malformed Slack Connector native-manager/enrollment.json"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, good_fetch, lambda _u, _t: archive)
                mock_run.assert_not_called()
            self.assertEqual(old_bin.read_bytes(), b"OLD_BIN_0_18_4")

    def test_slack_upgrade_recovers_drifted_linux_macos_and_windows_and_waits_for_inactive(self) -> None:
        from unittest.mock import patch
        import subprocess

        cases = [
            ("linux", "systemd_user", "acp-slack-adapter-test.service", "acp-slack-adapter", ["systemctl", "--user", "stop", "--no-block", "--", "acp-slack-adapter-test.service"]),
            ("macos", "launch_agent", "acp-slack-adapter-test-mac", "acp-slack-adapter", ["launchctl", "bootout", "gui/501/acp-slack-adapter-test-mac"]),
            ("windows", "scheduled_task", "acp-slack-adapter-test-task", "acp-slack-adapter.exe", ["schtasks", "/End", "/TN", "acp-slack-adapter-test-task"]),
        ]
        for plat, manager, svc_name, bin_name, expected_os_cmd in cases:
            with tempfile.TemporaryDirectory() as td:
                local = self._make_slack_local(Path(td))
                assert local.slack_home is not None
                old_bin = self._setup_native_slack(
                    local.slack_home,
                    bin_bytes=b"DRIFTED_BIN",
                    pinned_bytes=b"ORIGINAL_PINNED_BIN",
                    manager=manager,
                    svc_name=svc_name,
                    binary_name=bin_name,
                )
                archive, sha = self._make_slack_zip(b"FRESH_BIN_0_18_6", binary_name=bin_name)
                cmds: list[list[str]] = []
                status_calls = 0

                def fake_run(cmd: list[str], **_kwargs):
                    nonlocal status_calls
                    cmds.append(cmd)
                    if "native-status" in cmd:
                        status_calls += 1
                        st = "inactive" if status_calls >= 3 else "starting_or_unknown"
                        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"state": st}), stderr="")
                    if "native-stop" in cmd:
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Managed executable changed\n")
                    if cmd == expected_os_cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    if "native-start" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                    if "--version" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout="acp-slack-adapter 0.18.6\n", stderr="")
                    raise AssertionError(f"unexpected cmd: {cmd}")

                v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")
                fetch = self._slack_release_fetcher("test-triple", sha, tag="v0.18.6")
                with (
                    patch("agent_pack.upgrade._slack_asset_suffix", return_value=("test-triple", ".zip")),
                    patch("agent_pack.upgrade.subprocess.run", side_effect=fake_run),
                    patch("agent_pack.upgrade.os.getuid", return_value=501, create=True),
                    patch("agent_pack.upgrade.time.sleep"),
                ):
                    res = _upgrade_slack_connector(local, v, plat, 30.0, fetch, lambda _u, _t: archive)
                self.assertEqual(res.action, "upgraded")
                self.assertIn(expected_os_cmd, cmds)
                self.assertEqual(old_bin.read_bytes(), b"FRESH_BIN_0_18_6")

    def test_slack_upgrade_blocks_force_stop_on_malformed_sha_permission_errors_and_active_worker_locks(self) -> None:
        from unittest.mock import patch
        import subprocess

        # 1. Malformed metadata (non-64-hex, whitespace-padded UUID/SHA, uppercase SHA, or 64-digit JSON int) rejected
        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            req_id = str(uuid.uuid4())
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"BIN_A", req_id=req_id, manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            valid_other_sha = hashlib.sha256(b"OTHER").hexdigest()
            nm = local.slack_home / "native-manager"

            # Whitespace-prefixed UUID in active.json
            (nm / "active.json").write_text(json.dumps({"request_id": f" {req_id}"}), encoding="utf-8")
            self.assertIsNotNone(read_slack_native_pinned_sha(local.slack_home)[2])
            self.assertFalse(_can_force_stop_drifted_service(local.slack_home, old_bin, "Managed executable changed"))

            # Reset valid active.json; test malformed SHA values
            (nm / "active.json").write_text(json.dumps({"request_id": req_id}), encoding="utf-8")
            for bad_sha in ("truncated", f"{valid_other_sha} ", valid_other_sha.upper(), 10**63):
                (nm / "requests" / f"{req_id}.json").write_text(
                    json.dumps({"binding": {"binary_sha256": bad_sha}}), encoding="utf-8"
                )
                self.assertIsNotNone(read_slack_native_pinned_sha(local.slack_home)[2], f"should reject {bad_sha!r}")
                self.assertFalse(_can_force_stop_drifted_service(local.slack_home, old_bin, "Managed executable changed"))

            archive, sha = self._make_slack_zip(b"BIN_B")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")

            def fake_stop_drift_msg(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Managed executable changed")
                raise AssertionError(f"must not force-stop with malformed pinned SHA: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_stop_drift_msg),
            ):
                with self.assertRaisesRegex(RuntimeError, "Managed executable changed"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)

        # 2. Even with confirmed drift, non-drift refusal (worker active) OR held worker.lock/owner.lock blocks force-stop
        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(
                local.slack_home,
                bin_bytes=b"DRIFTED_BIN",
                pinned_bytes=b"OLD_PINNED",
                manager="systemd_user",
                svc_name="acp-slack-adapter-test.service",
            )
            archive, sha = self._make_slack_zip(b"NEW_BIN")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")

            def fake_worker_active(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Native update worker is active")
                raise AssertionError(f"must not force-stop while update worker is active: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_worker_active),
            ):
                with self.assertRaisesRegex(RuntimeError, "Native update worker is active"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)

            # Held worker.lock or owner.lock blocks force-stop even if stderr claims drift
            def fake_drift_with_lock(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Managed executable changed")
                raise AssertionError(f"must not force-stop when lock is held: {cmd}")

            for held_lock in ("worker.lock", "owner.lock"):
                with (
                    patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                    patch("agent_pack.upgrade.subprocess.run", side_effect=fake_drift_with_lock),
                    patch("agent_pack.upgrade._is_file_lock_available", side_effect=lambda p, _hl=held_lock: p.name != _hl),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Managed executable changed"):
                        _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)

        # 3. PermissionError on enrollment.json fails closed; PermissionError on service.lock returns False
        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            archive, sha = self._make_slack_zip(b"NEW_BIN")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")
            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch.object(Path, "read_text", side_effect=PermissionError("denied")),
            ):
                with self.assertRaisesRegex(RuntimeError, "Malformed or inaccessible"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)
            self.assertEqual(old_bin.read_bytes(), b"OLD_BIN")

            lock_path = local.slack_home / "service.lock"
            with patch.object(Path, "open", side_effect=PermissionError("denied")):
                self.assertFalse(_is_file_lock_available(lock_path))

    def test_slack_upgrade_aborts_if_drifted_service_never_becomes_inactive(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(
                local.slack_home,
                bin_bytes=b"DRIFTED_BIN",
                pinned_bytes=b"PINNED_OLD",
                manager="launch_agent",
                svc_name="acp-slack-adapter-test-mac",
            )
            archive, sha = self._make_slack_zip(b"NEW_BIN_0_18_6")
            fetch = self._slack_release_fetcher("aarch64-apple-darwin", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")

            def fake_stuck(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"starting_or_unknown"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Managed executable changed")
                if cmd[:2] == ["launchctl", "bootout"]:
                    return subprocess.CompletedProcess(cmd, 3, stdout="", stderr="No such process")
                raise AssertionError(f"must not swap or start when inactivity unconfirmed: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("aarch64-apple-darwin", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_stuck),
                patch("agent_pack.upgrade._wait_slack_service_inactive", return_value=False),
            ):
                with self.assertRaisesRegex(RuntimeError, "did not reach confirmed inactive state"):
                    _upgrade_slack_connector(local, v, "macos", 30.0, fetch, lambda _u, _t: archive)
            self.assertEqual(old_bin.read_bytes(), b"DRIFTED_BIN")

    def test_slack_upgrade_rollback_fences_admitted_start_and_recovers_pre_admission_and_unrunnable(self) -> None:
        from unittest.mock import patch
        import subprocess

        # Case 1: failed native-start AFTER admission (even while crash-looping/hung) -> fences via native-stop on NEW binary, then restores OLD bytes and starts
        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN_0_18_5", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            archive, sha = self._make_slack_zip(b"BROKEN_BIN_0_18_6")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")
            trace: list[tuple[str, bytes]] = []
            fenced_new_start = False

            def fake_admitted_crash_loop(cmd: list[str], **_kwargs):
                nonlocal fenced_new_start
                cur = old_bin.read_bytes()
                cur_sha = hashlib.sha256(cur).hexdigest()
                _r, pinned_sha, _e = read_slack_native_pinned_sha(local.slack_home)
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    if cur_sha != pinned_sha:
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Managed executable changed")
                    trace.append(("stop", cur))
                    if cur == b"BROKEN_BIN_0_18_6":
                        fenced_new_start = True
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                if "native-start" in cmd:
                    trace.append(("start", cur))
                    if cur == b"BROKEN_BIN_0_18_6":
                        # Model upstream admitting the new request hash before timing out / crash-looping
                        new_req = str(uuid.uuid4())
                        nm = local.slack_home / "native-manager"
                        (nm / "active.json").write_text(json.dumps({"request_id": new_req}), encoding="utf-8")
                        (nm / "requests" / f"{new_req}.json").write_text(
                            json.dumps({"binding": {"binary_sha256": cur_sha}}), encoding="utf-8"
                        )
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"starting_or_unknown"}', stderr="")
                    if not fenced_new_start:
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Previous native start is unresolved")
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_admitted_crash_loop),
            ):
                with self.assertRaisesRegex(RuntimeError, "fenced failed start, rolled back to prior binary"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)
            self.assertEqual(
                trace,
                [
                    ("stop", b"OLD_BIN_0_18_5"),
                    ("start", b"BROKEN_BIN_0_18_6"),
                    ("stop", b"BROKEN_BIN_0_18_6"),
                    ("start", b"OLD_BIN_0_18_5"),
                ],
            )
            self.assertEqual(old_bin.read_bytes(), b"OLD_BIN_0_18_5")

        # Case 2: failed native-start BEFORE admission AND unrunnable binary (OSError) -> pinned hash still matches prior_bytes -> restores directly without fence
        for mode in ("pre_admission", "unrunnable"):
            with tempfile.TemporaryDirectory() as td:
                local = self._make_slack_local(Path(td))
                assert local.slack_home is not None
                old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN_0_18_5", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
                archive, sha = self._make_slack_zip(b"BAD_NEW_BIN")
                fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
                v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")

                def fake_pre_admission(cmd: list[str], _mode=mode, **_kwargs):
                    cur = old_bin.read_bytes()
                    if "native-status" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                    if "native-stop" in cmd:
                        if cur == b"BAD_NEW_BIN":
                            raise AssertionError("must not call fence native-stop when pinned hash still equals prior_bytes")
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                    if "native-start" in cmd:
                        if cur == b"BAD_NEW_BIN":
                            if _mode == "unrunnable":
                                raise OSError("Exec format error")
                            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="invalid configuration before admission")
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                    raise AssertionError(f"unexpected cmd: {cmd}")

                with (
                    patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                    patch("agent_pack.upgrade.subprocess.run", side_effect=fake_pre_admission),
                ):
                    with self.assertRaisesRegex(RuntimeError, "rolled back to prior binary, and restarted"):
                        _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)
                self.assertEqual(old_bin.read_bytes(), b"OLD_BIN_0_18_5")

        # Case 3: same-bytes --force run with stale .prev MUST NOT downgrade to stale .prev on start failure
        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"CURRENT_0_18_5", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            (local.slack_home / "bin" / "acp-slack-adapter.prev").write_bytes(b"STALE_0_18_4")
            archive, sha = self._make_slack_zip(b"CURRENT_0_18_5")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.5")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.5", "up_to_date", str(old_bin), "")

            def fake_same_bytes_fail(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                if "native-start" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="start failed")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_same_bytes_fail),
            ):
                with self.assertRaisesRegex(RuntimeError, "binary bytes unchanged by this run"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)
            self.assertEqual(old_bin.read_bytes(), b"CURRENT_0_18_5")
            self.assertEqual((local.slack_home / "bin" / "acp-slack-adapter.prev").read_bytes(), b"STALE_0_18_4")

        # Case 4: failed start after admission where fencing native-stop fails -> skip overwrite and preserve new binary + .prev
        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN_0_18_5", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            archive, sha = self._make_slack_zip(b"NEW_BIN_0_18_6")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")

            def fake_fence_fails(cmd: list[str], **_kwargs):
                cur = old_bin.read_bytes()
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    if cur == b"NEW_BIN_0_18_6":
                        return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"unknown"}', stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                if "native-start" in cmd:
                    new_req = str(uuid.uuid4())
                    nm = local.slack_home / "native-manager"
                    (nm / "active.json").write_text(json.dumps({"request_id": new_req}), encoding="utf-8")
                    (nm / "requests" / f"{new_req}.json").write_text(
                        json.dumps({"binding": {"binary_sha256": hashlib.sha256(cur).hexdigest()}}), encoding="utf-8"
                    )
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"starting_or_unknown"}', stderr="")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_fence_fails),
            ):
                with self.assertRaisesRegex(RuntimeError, "failed to fence unfinished start"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)
            self.assertEqual(old_bin.read_bytes(), b"NEW_BIN_0_18_6")
            self.assertEqual((local.slack_home / "bin" / "acp-slack-adapter.prev").read_bytes(), b"OLD_BIN_0_18_5")

    def test_slack_upgrade_surfaces_swap_and_recovery_errors_and_cleans_staged_file(self) -> None:
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            local = self._make_slack_local(Path(td))
            assert local.slack_home is not None
            old_bin = self._setup_native_slack(local.slack_home, bin_bytes=b"OLD_BIN_0_18_5", manager="systemd_user", svc_name="acp-slack-adapter-test.service")
            archive, sha = self._make_slack_zip(b"NEW_BIN_0_18_6")
            fetch = self._slack_release_fetcher("x86_64-unknown-linux-gnu", sha, tag="v0.18.6")
            v = ComponentVersion("slack-connector", "0.18.5", "0.18.6", "outdated", str(old_bin), "")

            def fake_run(cmd: list[str], **_kwargs):
                if "native-status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"ready"}', stderr="")
                if "native-stop" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"state":"inactive"}', stderr="")
                if "native-start" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="restart failed")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with (
                patch("agent_pack.upgrade._slack_asset_suffix", return_value=("x86_64-unknown-linux-gnu", ".zip")),
                patch("agent_pack.upgrade.subprocess.run", side_effect=fake_run),
                patch("agent_pack.upgrade.os.replace", side_effect=PermissionError("locked")),
                patch("agent_pack.upgrade.time.sleep"),
            ):
                with self.assertRaisesRegex(RuntimeError, "restart of previous binary also failed"):
                    _upgrade_slack_connector(local, v, "linux", 30.0, fetch, lambda _u, _t: archive)
            self.assertFalse((local.slack_home / "bin" / ".acp-slack-adapter.new").exists())

    def test_verify_detects_slack_native_binding_hash_mismatch_and_corrupt_ids(self) -> None:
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

            req_id = str(uuid.uuid4())
            self._setup_native_slack(local.slack_home, bin_bytes=b"CURRENT_BINARY", binary_name=bin_name, req_id=req_id)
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

            # Path traversal, NUL byte, uppercase UUID, overlong request_id, and non-UTF-8 active.json all fail cleanly
            nm = local.slack_home / "native-manager"
            for bad_id in ("../enrollment", "bad\x00id", req_id.upper(), "a" * 500):
                (nm / "active.json").write_text(json.dumps({"request_id": bad_id}), encoding="utf-8")
                res = _check_slack_native_binding(local)
                self.assertIsNotNone(res)
                assert res is not None
                self.assertFalse(res.ok)
                self.assertIn("invalid request_id", res.detail)

            (nm / "active.json").write_bytes(b"\xff\xfe\x00invalid")
            utf_res = _check_slack_native_binding(local)
            self.assertIsNotNone(utf_res)
            assert utf_res is not None
            self.assertFalse(utf_res.ok)
            self.assertIn("Could not read native-manager/active.json", utf_res.detail)


if __name__ == "__main__":
    unittest.main()
