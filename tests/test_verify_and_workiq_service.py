"""Tests for pre-flight `verify_instance` and managed `workiq-mcp-bridge` service generation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent_pack.apply import apply_instance
from agent_pack.verify import _probe_mcp_endpoint, _probe_workiq_live_auth, verify_instance

REPO_ROOT = Path(__file__).resolve().parents[1]


class VerifyAndWorkiqServiceTests(unittest.TestCase):
    def test_managed_workiq_service_generates_pinned_bridge_and_syncs_vigil_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            cfg_root = root / "cfg"
            svc_dir = root / "services"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            (vigil_home / "secrets").mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/custom/node22/bin/node"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\nport = 47910\n',
                encoding="utf-8",
            )

            res = apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=svc_dir,
                manage_services=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="macos",
            )
            self.assertEqual(res.slug, "nova")
            # Pinned workiq package.json staged cleanly
            self.assertTrue((ai_home / "tools" / "workiq-mcp" / "package.json").is_file())
            # Managed workiq-mcp-bridge plist generated with pinned node + --account
            wiq_plist = svc_dir / "io.constellation.nova-workiq-mcp-bridge.plist"
            self.assertTrue(wiq_plist.is_file())
            parsed = plistlib.loads(wiq_plist.read_bytes())
            self.assertIn("--account", parsed["ProgramArguments"])
            self.assertIn("alex@example.com", parsed["ProgramArguments"])
            self.assertIn("/custom/node22/bin/node", parsed["ProgramArguments"])
            # Vigil's workiq-bridge-auth secret synced with AgentInstance's secret and free of trailing CR/LF
            auth_bytes = (ai_home / "secrets" / "workiq-bridge-auth").read_bytes()
            self.assertFalse(auth_bytes.endswith((b"\n", b"\r")))
            self.assertEqual(auth_bytes, (vigil_home / "secrets" / "workiq-bridge-auth").read_bytes())

    def test_apply_strips_trailing_newlines_from_unmanaged_and_new_sidecar_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_root = root / "config"
            ai_home = root / "AgentInstance" / "nova"
            vigil_home = root / "vigil" / "nova"
            slack_home = root / "slack" / "nova"
            (ai_home / "secrets").mkdir(parents=True)
            vigil_home.mkdir(parents=True)
            slack_home.mkdir(parents=True)
            # Pre-seed an unmanaged workiq-bridge-auth with legacy trailing CRLF + loose mode
            legacy_auth = ai_home / "secrets" / "workiq-bridge-auth"
            legacy_auth.write_bytes(b"Bearer preexisting-token\r\n")
            legacy_auth.chmod(0o644)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\nvigil_home = "{vigil_home}"\nslack_home = "{slack_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = true\nreach_browser = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = false\n',
                encoding="utf-8",
            )

            apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=root / "services",
                manage_services=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="macos",
            )

            # Unmanaged legacy workiq-bridge-auth was sanitized without rotating the token
            self.assertEqual(legacy_auth.read_bytes(), b"Bearer preexisting-token")
            if os.name == "posix":
                self.assertEqual(legacy_auth.stat().st_mode & 0o777, 0o600)
            # Newly created reach-browser-auth has no trailing CR/LF
            reach_auth = (ai_home / "secrets" / "reach-browser-auth").read_bytes()
            self.assertTrue(reach_auth.startswith(b"Bearer "))
            self.assertFalse(reach_auth.endswith((b"\n", b"\r")))

    def test_verify_instance_reports_clear_failures_when_vigil_is_not_running(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            cfg_root = root / "cfg"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = false\n',
                encoding="utf-8",
            )

            def fake_github_fetch(url: str, _timeout: float) -> str:
                if "pyproject.toml" in url:
                    return 'version = "0.1.34"\n'
                if "commits/main" in url:
                    return json.dumps({"sha": "0123456789abcdef"})
                if "engine.py" in url:
                    return 'DEFAULT_VERSION = "0.15.21"\n'
                if "releases/latest" in url:
                    return json.dumps({"tag_name": "v0.18.4", "assets": []})
                raise AssertionError(f"Unexpected remote URL in test: {url}")

            with patch.dict("os.environ", {"GITHUB_TOKEN": "", "GH_TOKEN": ""}), \
                 patch("urllib.request.urlopen", side_effect=AssertionError("Live network call forbidden")) as mock_urlopen, \
                 patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("Live network call forbidden")) as mock_open, \
                 patch("agent_pack.upgrade._http_get_text", side_effect=fake_github_fetch) as mock_fetch:
                report = verify_instance("nova", config_root=cfg_root, check_mcp=False, timeout_s=2.0)
            mock_urlopen.assert_not_called()
            mock_open.assert_not_called()
            self.assertGreaterEqual(mock_fetch.call_count, 3)
            self.assertFalse(report.ok)
            by_name = {c.name: c for c in report.checks}
            self.assertTrue(by_name["config_files"].ok)
            self.assertFalse(by_name["vigil_daemon"].ok)
            self.assertIn("Install Vigil", by_name["vigil_daemon"].remedy)
            self.assertFalse(by_name["vigil_acp"].ok)
            self.assertIn("0.1.34", by_name["version:vigil"].detail)
            self.assertIn("0.15.21", by_name["version:agent-runtime"].detail)

    def test_apply_reconciles_through_live_instance_api_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "svc"
            (ai_home / "engine").mkdir(parents=True)
            # Disk ahead of live rev (drifted state!)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 8, "config": {"instructions": "stale-disk", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\nvigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = false\n',
                encoding="utf-8",
            )
            live_calls: list[tuple[int, str]] = []

            def fake_get(_home: Path):
                return {"revision": 5, "config": {"instructions": "old-live", "tool_connections": []}}

            def fake_put(_home: Path, expected_rev: int, cfg: dict):
                live_calls.append((expected_rev, cfg["instructions"]))
                return {"revision": expected_rev + 1, "config": cfg}

            with patch("agent_pack.apply._get_live_instance_config", side_effect=fake_get), \
                 patch("agent_pack.apply._put_live_instance_config", side_effect=fake_put):
                res = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            self.assertEqual(len(live_calls), 1)
            self.assertEqual(live_calls[0][0], 5)
            self.assertIn("You are Nova", live_calls[0][1])
            self.assertTrue(any("live API rev 6" in c for c in res.changed_files))

    def test_workiq_passive_label_and_live_auth_probe(self) -> None:
        class _FakeResp:
            status = 200

            def __init__(self, payload: dict) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        with tempfile.TemporaryDirectory() as td:
            auth = Path(td) / "auth"
            auth.write_text("Bearer tok", encoding="utf-8")
            with patch("urllib.request.urlopen", return_value=_FakeResp({"result": {"tools": [{"name": "fetch"}]}})):
                passive = _probe_mcp_endpoint("workiq", "http://127.0.0.1:47910/mcp", auth, False, 5.0)
            self.assertTrue(passive.ok)
            self.assertIn("transport/discovery only", passive.detail)

            with patch("urllib.request.urlopen", return_value=_FakeResp({"result": {"structuredContent": {"results": [{"statusCode": 200, "data": {"mail": "alex@example.com"}}]}}}) ):
                live_ok = _probe_workiq_live_auth("http://127.0.0.1:47910/mcp", auth, 5.0)
            self.assertTrue(live_ok.ok)
            self.assertIn("alex@example.com", live_ok.detail)

            with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
                live_timeout = _probe_workiq_live_auth("http://127.0.0.1:47910/mcp", auth, 5.0)
            self.assertFalse(live_timeout.ok)
            self.assertIn("530084", live_timeout.detail)

    def test_verify_slack_acp_target_checks_bypass_home_match_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            slack_home = root / "slack"
            cfg_root = root / "cfg"
            exe_name = "agent-instance.exe" if sys.platform == "win32" else "agent-instance"
            (ai_home / "bin").mkdir(parents=True)
            ai_bin = ai_home / "bin" / exe_name
            ai_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "hi", "tool_connections": []}}),
                encoding="utf-8",
            )
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text("schema = 1\n", encoding="utf-8")
            slack_home.mkdir(parents=True)
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'slack_home = {json.dumps(str(slack_home))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "UTC"\n[integrations]\nworkiq = false\n',
                encoding="utf-8",
            )

            # 1. Bypassing AgentInstance (pointing directly to Vigil) -> WARN
            (slack_home / "adapter.json").write_text(
                json.dumps({"acp": {"command": str(vigil_home / "venv" / "bin" / "vigil")}}),
                encoding="utf-8",
            )
            r1 = verify_instance("nova", config_root=cfg_root, check_acp=False, check_mcp=False, check_versions=False, timeout_s=1.0)
            by1 = {c.name: c for c in r1.checks}
            self.assertFalse(by1["slack_acp_target"].ok)
            self.assertIn("bypasses AgentInstance", by1["slack_acp_target"].detail)

            # 2. Pointing to AgentInstance with matching --home -> OK
            (slack_home / "adapter.json").write_text(
                json.dumps({"acp": {"command": str(ai_bin), "args": ["acp", "--home", str(ai_home)]}}),
                encoding="utf-8",
            )
            r2 = verify_instance("nova", config_root=cfg_root, check_acp=False, check_mcp=False, check_versions=False, timeout_s=1.0)
            by2 = {c.name: c for c in r2.checks}
            self.assertTrue(by2["slack_acp_target"].ok)

            # 3. Pointing to AgentInstance with wrong --home -> WARN
            (slack_home / "adapter.json").write_text(
                json.dumps({"acp": {"command": str(ai_bin), "args": ["acp", "--home", str(root / "other")]}}),
                encoding="utf-8",
            )
            r3 = verify_instance("nova", config_root=cfg_root, check_acp=False, check_mcp=False, check_versions=False, timeout_s=1.0)
            by3 = {c.name: c for c in r3.checks}
            self.assertFalse(by3["slack_acp_target"].ok)
            self.assertIn("does not match", by3["slack_acp_target"].detail)

            # 4. Invalid adapter.json -> WARN (not silently suppressed)
            (slack_home / "adapter.json").write_text("{not-json", encoding="utf-8")
            r4 = verify_instance("nova", config_root=cfg_root, check_acp=False, check_mcp=False, check_versions=False, timeout_s=1.0)
            by4 = {c.name: c for c in r4.checks}
            self.assertFalse(by4["slack_acp_target"].ok)
            self.assertIn("Invalid adapter.json", by4["slack_acp_target"].detail)


if __name__ == "__main__":
    unittest.main()
