"""Tests for pre-flight `verify_instance` and managed `workiq-mcp-bridge` service generation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent_pack.apply import apply_instance
from agent_pack.pack import load_local_config
from agent_pack.runtime_checks import check_workiq_service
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

            custom_node = root / "custom-node22" / "bin" / "node"
            custom_node.parent.mkdir(parents=True)
            custom_node.write_text("#!/bin/sh\necho v26.15.1\n", encoding="utf-8")
            custom_node.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "{custom_node}"\n\n'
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
            self.assertIn(str(custom_node), parsed["ProgramArguments"])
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

    def test_apply_mints_acp_token_wires_tls_and_reach_allowlist_and_verify_checks_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            slack_home = root / "slack"
            cfg_root = root / "cfg"
            svc_dir = root / "services"
            (ai_home / "bin").mkdir(parents=True)
            (ai_home / "tls").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            (ai_home / "tls" / "root-ca.crt").write_text("FAKE-CA\n", encoding="utf-8")
            (ai_home / "endpoints.json").write_text(json.dumps({"base_url": "https://127.0.0.1:45567"}), encoding="utf-8")
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": [], "backend": {"env": {}}}}),
                encoding="utf-8",
            )
            ai_bin = ai_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
            ai_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            (vigil_home / "engine" / "home").mkdir(parents=True)
            (vigil_home / "engine" / "home" / "runtime.json").write_text(
                json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8"
            )
            (vigil_home / "vigil.toml").write_text(
                '[runtimes.native]\nkind = "native"\ncommand = ["agent-runtime"]\n', encoding="utf-8"
            )
            slack_home.mkdir(parents=True)
            (slack_home / "endpoints.json").write_text(json.dumps({"base_url": "http://127.0.0.1:39791"}), encoding="utf-8")
            (slack_home / "adapter.json").write_text(
                json.dumps({
                    "acp": {"command": str(ai_bin), "args": ["acp", "--home", str(ai_home)]},
                    "participation": "ambient",
                    "context": {"enabled": True, "owner_slack_user_id": "U123"},
                }),
                encoding="utf-8",
            )

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/google-workspace"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'slack_home = {json.dumps(str(slack_home))}\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "America/Los_Angeles"\n'
                f'[integrations]\ngoogle_workspace = true\nreach_browser = true\n'
                f'[integrations.reach_browser_config]\nport = 7334\n'
                f'link_file = {json.dumps(str(ai_home / "secrets" / "link.json"))}\n'
                f'allowed_profile_ids = ["personal-pid"]\n'
                f'allowed_accounts = ["alex@example.com"]\n',
                encoding="utf-8",
            )

            # Before apply: verify fails loudly on missing secrets/acp-token and unverified slack provider
            r_before = verify_instance("nova", config_root=cfg_root, check_acp=False, check_mcp=False, check_versions=False, timeout_s=1.0)
            by_before = {c.name: c for c in r_before.checks}
            self.assertFalse(by_before["acp_token_scopes"].ok)
            self.assertFalse(by_before["slack_context"].ok)
            self.assertIn("ambient", by_before["slack_context"].detail)
            self.assertIn("provider=unverified", by_before["slack_context"].detail)

            # Mock live AgentInstance CLI for GET /config, PUT /config, POST /tokens, GET /tokens
            class _Proc:
                def __init__(self, rc: int, out: str) -> None:
                    self.returncode = rc
                    self.stdout = out
                    self.stderr = ""

            stored_cfg = {"revision": 1, "config": {"instructions": "", "tool_connections": [], "backend": {"env": {}}}}
            tokens_list: list[dict] = []

            def _fake_run(argv, **_kw):
                if "POST" in argv and "/api/v1/tokens" in argv:
                    tokens_list.append({"name": "Local default ACP", "scopes": ["acp", "tools:use", "context:owner"]})
                    return _Proc(0, json.dumps({"token": "tok_scoped_secret_123"}))
                if "GET" in argv and "/api/v1/context/providers" in argv:
                    return _Proc(0, json.dumps({"providers": [{"id": "slack:test", "enabled": True}]}))
                if "GET" in argv and "/api/v1/tokens" in argv:
                    return _Proc(0, json.dumps(tokens_list))
                if "GET" in argv and "/api/v1/config" in argv:
                    return _Proc(0, json.dumps(stored_cfg))
                if "PUT" in argv and "/api/v1/config" in argv:
                    idx = argv.index("--file")
                    body = json.loads(Path(argv[idx + 1]).read_text(encoding="utf-8"))
                    stored_cfg["revision"] = body["expected_revision"] + 1
                    stored_cfg["config"] = body["config"]
                    return _Proc(0, json.dumps(stored_cfg))
                return _Proc(1, "")

            with patch("agent_pack.apply.subprocess.run", side_effect=_fake_run):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )

            # 1. Scoped secrets/acp-token minted
            self.assertEqual((ai_home / "secrets" / "acp-token").read_text(encoding="utf-8"), "tok_scoped_secret_123")
            # 2. Combined CA bundle written & SSL_CERT_FILE wired cleanly without corrupting [runtimes.native]
            import tomllib
            bundle_path = str(ai_home / "tls" / "combined-ca-bundle.pem")
            self.assertTrue(Path(bundle_path).is_file())
            self.assertEqual(stored_cfg["config"]["backend"]["env"]["SSL_CERT_FILE"], bundle_path)
            vt_parsed = tomllib.loads((vigil_home / "vigil.toml").read_text(encoding="utf-8"))
            self.assertEqual(vt_parsed["runtimes"]["native"]["kind"], "native")
            self.assertEqual(vt_parsed["runtimes"]["native"]["command"], ["agent-runtime"])
            self.assertEqual(vt_parsed["runtimes"]["native"]["env"]["SSL_CERT_FILE"], bundle_path)
            # 3. Context MCP URLs trusted in runtime.json
            rt = json.loads((vigil_home / "engine" / "home" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("https://127.0.0.1:45567/context/mcp", rt["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:39791/context/mcp", rt["trusted_mcp_readonly_urls"])
            # 4. Reach guard systemd unit carries profile allowlist env vars
            unit_txt = (svc_dir / "agent-pack-nova-reach-guard.service").read_text(encoding="utf-8")
            self.assertIn("REACH_ALLOWED_PROFILE_IDS=personal-pid", unit_txt)
            self.assertIn("REACH_ALLOWED_ACCOUNTS=alex@example.com", unit_txt)

            # 5. verify_instance now passes acp_token_scopes AND slack_context
            with patch("agent_pack.verify.subprocess.run", side_effect=_fake_run):
                r_after = verify_instance("nova", config_root=cfg_root, check_acp=False, check_mcp=False, check_versions=False, timeout_s=1.0)
            by_after = {c.name: c for c in r_after.checks}
            self.assertTrue(by_after["acp_token_scopes"].ok)
            self.assertTrue(by_after["slack_context"].ok)
            self.assertIn("provider=registered", by_after["slack_context"].detail)

    def test_apply_auto_wires_slack_context_provider_and_owner_dm_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            slack_home = root / "slack"
            cfg_root = root / "cfg"
            svc_dir = root / "services"
            (ai_home / "bin").mkdir(parents=True)
            (ai_home / "tls").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            (ai_home / "tls" / "root-ca.crt").write_text("FAKE-CA\n", encoding="utf-8")
            (ai_home / "endpoints.json").write_text(json.dumps({"base_url": "https://127.0.0.1:45567"}), encoding="utf-8")
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": [], "backend": {"env": {}}, "server": {"port": 45567, "public_url": None}}}),
                encoding="utf-8",
            )
            ai_bin = ai_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
            ai_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            (ai_home / "secrets" / "acp-token").write_text("existing-acp-tok", encoding="utf-8")

            (vigil_home / "engine" / "home").mkdir(parents=True)
            (vigil_home / "engine" / "home" / "runtime.json").write_text(
                json.dumps({"trusted_mcp_readonly_urls": [], "allowed_mcp_mutations": []}), encoding="utf-8"
            )
            (vigil_home / "vigil.toml").write_text(
                '[owner]\nname = "Alex"\nidentities = [{ surface = "slack:T123", handle = "U0OWNER99" }]\n\n'
                '[runtimes.native]\nkind = "native"\ncommand = ["agent-runtime"]\n',
                encoding="utf-8",
            )
            (slack_home / "bin").mkdir(parents=True)
            (slack_home / "secrets").mkdir(parents=True)
            slack_bin = slack_home / "bin" / ("acp-slack-adapter.exe" if sys.platform == "win32" else "acp-slack-adapter")
            slack_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            (slack_home / "endpoints.json").write_text(json.dumps({"base_url": "http://127.0.0.1:39791"}), encoding="utf-8")
            slack_adapter_doc = {
                "id": "slack-adapter-test-1",
                "revision": 3,
                "participation": "mentions",
                "slack": {"team_id": "T123", "channels": []},
                "context": {"enabled": False, "owner_slack_user_id": "", "thread_only_grants": False},
            }
            (slack_home / "adapter.json").write_text(json.dumps(slack_adapter_doc), encoding="utf-8")

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'slack_home = {json.dumps(str(slack_home))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "America/Los_Angeles"\n'
                f'[policy]\napproval_policy = "ask"\n'
                f'[integrations]\n'
                f'[integrations.slack_config]\n'
                f'participation = "ambient"\n'
                f'main_channel_replies = ["C0MYBOTS"]\n',
                encoding="utf-8",
            )

            class _Proc:
                def __init__(self, rc: int, out: str) -> None:
                    self.returncode = rc
                    self.stdout = out
                    self.stderr = ""

            providers_state: list[dict] = [{"id": "other:1", "label": "Other", "url": "http://127.0.0.1:9999", "secret_ref": "other-tok", "enabled": True}]
            ai_cfg = {"revision": 1, "config": {"instructions": "", "tool_connections": [], "backend": {"env": {}}, "server": {"port": 45567, "public_url": None}}}
            minted_scopes: list[list[str]] = []

            def _fake_run(argv, **_kw):
                if str(slack_bin) in argv[0]:
                    if "GET" in argv and "config" in argv:
                        return _Proc(0, json.dumps(slack_adapter_doc))
                    if "PUT" in argv and "config" in argv:
                        idx = argv.index("--body-file")
                        body = json.loads(Path(argv[idx + 1]).read_text(encoding="utf-8"))
                        slack_adapter_doc.clear()
                        slack_adapter_doc.update(body["config"])
                        slack_adapter_doc["revision"] = body["expected_revision"] + 1
                        (slack_home / "adapter.json").write_text(json.dumps(slack_adapter_doc), encoding="utf-8")
                        return _Proc(0, json.dumps(slack_adapter_doc))
                    if "POST" in argv and "tokens" in argv:
                        idx = argv.index("--body-file")
                        req = json.loads(Path(argv[idx + 1]).read_text(encoding="utf-8"))
                        minted_scopes.append(list(req.get("scopes") or []))
                        return _Proc(0, json.dumps({"id": "ctx-tok-1", "token": "scoped-context-only-tok"}))
                if "GET" in argv and "/api/v1/context/providers" in argv:
                    return _Proc(0, json.dumps({"providers": providers_state}))
                if "PUT" in argv and "/api/v1/context/providers" in argv:
                    idx = argv.index("--file")
                    providers_state[:] = json.loads(Path(argv[idx + 1]).read_text(encoding="utf-8"))["providers"]
                    return _Proc(0, json.dumps({"providers": providers_state}))
                if "GET" in argv and "/api/v1/config" in argv:
                    return _Proc(0, json.dumps(ai_cfg))
                if "PUT" in argv and "/api/v1/config" in argv:
                    idx = argv.index("--file")
                    body = json.loads(Path(argv[idx + 1]).read_text(encoding="utf-8"))
                    ai_cfg["revision"] = body["expected_revision"] + 1
                    ai_cfg["config"] = body["config"]
                    return _Proc(0, json.dumps(ai_cfg))
                return _Proc(1, "")

            with patch("agent_pack.apply.subprocess.run", side_effect=_fake_run):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )

            # 1. Slack Connector auto-configured from exact-team vigil.toml owner identity + slack_config
            self.assertTrue(slack_adapter_doc["context"]["enabled"])
            self.assertEqual(slack_adapter_doc["context"]["owner_slack_user_id"], "U0OWNER99")
            self.assertEqual(slack_adapter_doc["participation"], "ambient")
            self.assertEqual(slack_adapter_doc["slack"]["main_channel_replies"], ["C0MYBOTS"])
            # 2. Least-privilege ["context"] token minted (NOT admin control-token!) & adapter-scoped provider registered
            self.assertEqual(minted_scopes, [["context"]])
            self.assertEqual((ai_home / "secrets" / "slack-context-slack-adapte").read_text(encoding="utf-8"), "scoped-context-only-tok")
            self.assertEqual([p["id"] for p in providers_state], ["other:1", "slack:slack-adapter-test-1"])
            # 3. Under default personal-assistant approval_policy='ask', NO internal mutations are silently added
            rt_ask = json.loads((vigil_home / "engine" / "home" / "runtime.json").read_text(encoding="utf-8"))
            self.assertEqual(rt_ask["allowed_mcp_mutations"], [])
            # 4. Opting into preapprove_internal_context = true adds safe internal context + owner-DM mutations
            (inst_cfg / "local.toml").write_text(
                (inst_cfg / "local.toml").read_text(encoding="utf-8") + "preapprove_internal_context = true\n",
                encoding="utf-8",
            )
            with patch("agent_pack.apply.subprocess.run", side_effect=_fake_run):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
            rt = json.loads((vigil_home / "engine" / "home" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:39791/context/mcp#slack_owner_message", rt["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:39791/context/mcp#slack_follow_up", rt["allowed_mcp_mutations"])
            self.assertIn("https://127.0.0.1:45567/context/mcp#memory_remember", rt["allowed_mcp_mutations"])
            # 5. Loopback server.public_url defaulted automatically
            self.assertEqual(ai_cfg["config"]["server"]["public_url"], "https://127.0.0.1:45567")

    def test_managed_workiq_service_prefers_native_binary_and_account_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "svc"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            (vigil_home / "secrets").mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")
            native_bin = ai_home / "tools" / "workiq-mcp" / "node_modules" / "@microsoft" / "workiq" / "bin" / "osx-arm64" / "workiq"
            native_bin.parent.mkdir(parents=True)
            native_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            native_bin.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{ai_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/custom/node/bin/node"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\nport = 47910\naccount = "upn@example.com"\n',
                encoding="utf-8",
            )

            with patch("agent_pack.apply.py_platform.machine", return_value="arm64"):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            parsed = plistlib.loads((svc_dir / "io.constellation.nova-workiq-mcp-bridge.plist").read_bytes())
            argv = parsed["ProgramArguments"]
            self.assertIn(str(native_bin), argv)
            self.assertNotIn("/custom/node/bin/node", argv)
            self.assertIn("upn@example.com", argv)

    def test_probe_mcp_endpoint_fails_on_jsonrpc_error_and_workiq_health_auth_required(self) -> None:
        class _FakeResp:
            def __init__(self, payload: dict, status: int = 200) -> None:
                self.status = status
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with tempfile.TemporaryDirectory() as td:
            auth_file = Path(td) / "auth"
            auth_file.write_text("Bearer tok", encoding="utf-8")

            # 1. JSON-RPC error (e.g. missing node binary) must fail, never pass as 0 tools.
            err_payload = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "Failed to spawn: ENOENT"}}
            with patch("urllib.request.urlopen", return_value=_FakeResp(err_payload)):
                res = _probe_mcp_endpoint("workiq", "http://127.0.0.1:47910/mcp", auth_file, optional=False, timeout_s=5.0)
            self.assertFalse(res.ok)
            self.assertIn("ENOENT", res.detail)

            # 2. Bridge /health auth_required surfaces clearly on mcp:workiq probe.
            tools_payload = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "fetch"}]}}
            health_payload = {
                "status": "ok",
                "upstream_ready": True,
                "auth_required": True,
                "last_error": {"message": "WorkIQ re-authentication required", "remedy": "Run workiq auth login"},
            }
            with patch("urllib.request.urlopen", side_effect=[_FakeResp(tools_payload), _FakeResp(health_payload)]):
                res_auth = _probe_mcp_endpoint("workiq", "http://127.0.0.1:47910/mcp", auth_file, optional=False, timeout_s=5.0)
            self.assertFalse(res_auth.ok)
            self.assertIn("re-authentication required", res_auth.detail)
            self.assertIn("workiq auth login", res_auth.remedy)

            # 3. _probe_workiq_live_auth surfaces JSON-RPC auth error cleanly.
            live_err = {
                "jsonrpc": "2.0",
                "id": 2,
                "error": {
                    "code": -32002,
                    "message": "WorkIQ re-authentication required: AADSTS530084",
                    "data": {"auth_required": True, "remedy": "Run workiq auth login in work profile"},
                },
            }
            with patch("urllib.request.urlopen", return_value=_FakeResp(live_err)):
                res_live = _probe_workiq_live_auth("http://127.0.0.1:47910/mcp", auth_file, timeout_s=5.0)
            self.assertFalse(res_live.ok)
            self.assertIn("530084", res_live.detail)
            self.assertIn("work profile", res_live.remedy)

    def test_verify_detects_missing_global_and_per_sidecar_node_bin(self) -> None:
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
            # 1. ado uses dead per-sidecar override, azure_readonly inherits dead [tools].node_bin:
            #    verify emits ONE unified `node_runtime` check (no duplicate `node_bin` check).
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/global/node"\n\n'
                f'[integrations]\nworkiq = false\nado = true\nazure_readonly = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\nnode_bin = "/deleted/ado/node"\n',
                encoding="utf-8",
            )

            report = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            names = [c.name for c in report.checks]
            self.assertNotIn("node_bin", names)
            self.assertEqual(names.count("node_runtime"), 1)
            by_name = {c.name: c for c in report.checks}
            nr = by_name["node_runtime"]
            self.assertFalse(nr.ok)
            self.assertIn("[tools].node_bin", nr.detail)
            self.assertIn("/deleted/global/node", nr.detail)
            self.assertIn("[integrations.ado_config].node_bin", nr.detail)
            self.assertIn("/deleted/ado/node", nr.detail)
            self.assertIn("22.23.4+", nr.remedy)
            self.assertIn("agent-pack apply --instance nova", nr.remedy)

            # 2. When ado uses a valid compliant per-sidecar override and is the only Node sidecar,
            #    an unused dead [tools].node_bin must NOT fail verify.
            real_node = root / "node22" / "bin" / "node"
            real_node.parent.mkdir(parents=True)
            real_node.write_text("#!/bin/sh\necho v22.23.4\n", encoding="utf-8")
            real_node.chmod(0o755)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/unused/global/node"\n\n'
                f'[integrations]\nworkiq = false\nado = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\nnode_bin = {json.dumps(str(real_node))}\n',
                encoding="utf-8",
            )
            report_override_ok = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            by_override = {c.name: c for c in report_override_ok.checks}
            self.assertTrue(by_override["node_runtime"].ok)
            self.assertIn(str(real_node), by_override["node_runtime"].detail)
            self.assertNotIn("/deleted/unused/global/node", by_override["node_runtime"].detail)

            # 3. Valid compliant global [tools].node_bin passes cleanly.
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = {json.dumps(str(real_node))}\n\n'
                f'[integrations]\nworkiq = false\nado = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\n',
                encoding="utf-8",
            )
            report_ok = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            by_ok = {c.name: c for c in report_ok.checks}
            self.assertTrue(by_ok["node_runtime"].ok)
            self.assertIn(str(real_node), by_ok["node_runtime"].detail)
            self.assertIn("v22.23.4", by_ok["node_runtime"].detail)

    def test_probe_mcp_endpoint_surfaces_bridge_node_fallback_and_node_source_missing(self) -> None:
        import urllib.error

        class _FakeResp:
            def __init__(self, payload: dict, status: int = 200) -> None:
                self.status = status
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with tempfile.TemporaryDirectory() as td:
            auth_file = Path(td) / "auth"
            auth_file.write_text("Bearer tok", encoding="utf-8")
            tools_payload = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "list_repos"}]}}

            # 1. /health reports node_fallback=true + node_version -> stays ok=True with clear diagnostic & remedy.
            fb_health = {
                "status": "ok",
                "node_fallback": True,
                "node_source": "fallback",
                "node_path": "/opt/homebrew/opt/node@22/bin/node",
                "node_version": "v22.23.4",
            }
            with patch("urllib.request.urlopen", side_effect=[_FakeResp(tools_payload), _FakeResp(fb_health)]):
                res_fb = _probe_mcp_endpoint(
                    "ado", "http://127.0.0.1:47911/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertTrue(res_fb.ok)
            self.assertIn("node_fallback active", res_fb.detail)
            self.assertIn("/opt/homebrew/opt/node@22/bin/node", res_fb.detail)
            self.assertIn("v22.23.4", res_fb.detail)
            self.assertIn("agent-pack apply --instance nova", res_fb.detail)
            self.assertIn("agent-pack apply --instance nova", res_fb.remedy)

            # 2. /health reports node_source=="missing" on 200 -> fails with actionable remedy.
            missing_health = {
                "status": "degraded",
                "node_source": "missing",
                "configured_node": "/deleted/node20/bin/node",
            }
            with patch("urllib.request.urlopen", side_effect=[_FakeResp(tools_payload), _FakeResp(missing_health)]):
                res_miss = _probe_mcp_endpoint(
                    "ado", "http://127.0.0.1:47911/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertFalse(res_miss.ok)
            self.assertIn("node_source=missing", res_miss.detail)
            self.assertIn("/deleted/node20/bin/node", res_miss.detail)
            self.assertIn("agent-pack apply --instance nova", res_miss.remedy)

            # 3. /health reports node_source=="broken" + node_version on 200 -> fails with clear Node remedy.
            broken_health = {
                "status": "degraded",
                "node_source": "broken",
                "node_version": "v20.11.0",
                "configured_node": "/old/node20/bin/node",
            }
            with patch("urllib.request.urlopen", side_effect=[_FakeResp(tools_payload), _FakeResp(broken_health)]):
                res_broken = _probe_mcp_endpoint(
                    "ado", "http://127.0.0.1:47911/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertFalse(res_broken.ok)
            self.assertIn("node_source=broken", res_broken.detail)
            self.assertIn("v20.11.0", res_broken.detail)
            self.assertIn("22.23.4+", res_broken.remedy)
            self.assertIn("agent-pack apply --instance nova", res_broken.remedy)

            # 4. JSON-RPC error paired with /health node_source=="missing" or "broken" -> surfaces both.
            rpc_err = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "spawn ENOENT"}}
            with patch("urllib.request.urlopen", side_effect=[_FakeResp(rpc_err), _FakeResp(missing_health)]):
                res_rpc = _probe_mcp_endpoint(
                    "azure-readonly", "http://127.0.0.1:47912/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertFalse(res_rpc.ok)
            self.assertIn("node_source=missing", res_rpc.detail)
            self.assertIn("Node.js 22+ LTS", res_rpc.remedy)

            with patch("urllib.request.urlopen", side_effect=[_FakeResp(rpc_err), _FakeResp(broken_health)]):
                res_rpc_broken = _probe_mcp_endpoint(
                    "azure-readonly", "http://127.0.0.1:47912/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertFalse(res_rpc_broken.ok)
            self.assertIn("node_source=broken", res_rpc_broken.detail)
            self.assertIn("v20.11.0", res_rpc_broken.detail)
            self.assertIn("Node.js 22+ LTS", res_rpc_broken.remedy)

            # 5. HTTP 503 paired with /health node_source=="missing" or "broken" -> surfaces cleanly.
            http_503 = urllib.error.HTTPError("http://127.0.0.1:47912/mcp", 503, "Service Unavailable", {}, None)
            with patch("urllib.request.urlopen", side_effect=[http_503, _FakeResp(missing_health)]):
                res_503 = _probe_mcp_endpoint(
                    "azure-readonly", "http://127.0.0.1:47912/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertFalse(res_503.ok)
            self.assertIn("node_source=missing", res_503.detail)
            self.assertIn("agent-pack apply --instance nova", res_503.remedy)

            with patch("urllib.request.urlopen", side_effect=[http_503, _FakeResp(broken_health)]):
                res_503_broken = _probe_mcp_endpoint(
                    "azure-readonly", "http://127.0.0.1:47912/mcp", auth_file, optional=True, timeout_s=5.0, slug="nova"
                )
            self.assertFalse(res_503_broken.ok)
            self.assertIn("node_source=broken", res_503_broken.detail)
            self.assertIn("v20.11.0", res_503_broken.detail)
            self.assertIn("agent-pack apply --instance nova", res_503_broken.remedy)

    def test_workiq_native_binary_succeeds_even_without_any_host_node(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "svc"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            (vigil_home / "secrets").mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")
            native_bin = ai_home / "tools" / "workiq-mcp" / "node_modules" / "@microsoft" / "workiq" / "bin" / "osx-arm64" / "workiq"
            native_bin.parent.mkdir(parents=True)
            native_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            native_bin.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/global/node"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\nnode_bin = "/deleted/node"\n',
                encoding="utf-8",
            )

            # 1. With zero host Node and zero npm, apply succeeds cleanly using native WorkIQ binary,
            #    still syncs package.json, and notes that npm update was skipped.
            with patch("agent_pack.apply.py_platform.machine", return_value="arm64"), \
                 patch("agent_pack.apply.resolve_trusted_node", return_value=None), \
                 patch("agent_pack.node_runtime.shutil.which", return_value=None), \
                 patch("agent_pack.apply.subprocess.run", side_effect=AssertionError("npm must not run when unavailable")):
                res = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            self.assertEqual(res.slug, "nova")
            parsed = plistlib.loads((svc_dir / "io.constellation.nova-workiq-mcp-bridge.plist").read_bytes())
            self.assertIn(str(native_bin), parsed["ProgramArguments"])
            self.assertTrue((ai_home / "tools" / "workiq-mcp" / "package.json").is_file())
            self.assertTrue(any("skipped workiq-mcp update" in n for n in res.notes))

            # 2. When package.json changes and npm IS available, updates are NOT frozen: npm runs!
            (ai_home / "tools" / "workiq-mcp" / "package.json").write_text('{"name":"stale"}\n', encoding="utf-8")
            npm_calls: list[list[str]] = []

            def _fake_npm(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                npm_calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with patch("agent_pack.apply.py_platform.machine", return_value="arm64"), \
                 patch("agent_pack.apply.resolve_trusted_node", return_value=None), \
                 patch("agent_pack.node_runtime.shutil.which", return_value="/usr/local/bin/npm"), \
                 patch("agent_pack.apply.subprocess.run", side_effect=_fake_npm):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            self.assertEqual(len(npm_calls), 1)
            self.assertEqual(npm_calls[0][0], "/usr/local/bin/npm")

            # 2b. If npm refresh fails while the native binary already exists, apply still succeeds with a note.
            (ai_home / "tools" / "workiq-mcp" / "package.json").write_text('{"name":"stale2"}\n', encoding="utf-8")
            with patch("agent_pack.apply.py_platform.machine", return_value="arm64"), \
                 patch("agent_pack.apply.resolve_trusted_node", return_value=None), \
                 patch("agent_pack.node_runtime.shutil.which", return_value="/usr/local/bin/npm"), \
                 patch("agent_pack.apply.subprocess.run", side_effect=subprocess.CalledProcessError(1, ["npm"])):
                res_npm_err = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            self.assertTrue(any("continuing with existing native WorkIQ binary" in n for n in res_npm_err.notes))

            # 3. Verify skips unused dead node_bin/node_runtime identically on macOS AND Linux!
            with patch("agent_pack.apply.py_platform.machine", return_value="arm64"):
                report = verify_instance(
                    "nova",
                    config_root=cfg_root,
                    check_acp=False,
                    check_mcp=False,
                    check_versions=False,
                    timeout_s=1.0,
                    platform_override="macos",
                )
            check_names = {c.name for c in report.checks}
            self.assertNotIn("node_bin", check_names)
            self.assertNotIn("node_runtime", check_names)

            linux_native_bin = ai_home / "tools" / "workiq-mcp" / "node_modules" / "@microsoft" / "workiq" / "bin" / "linux-x64" / "workiq"
            linux_native_bin.parent.mkdir(parents=True)
            linux_native_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            linux_native_bin.chmod(0o755)
            with patch("agent_pack.apply.py_platform.machine", return_value="x86_64"):
                report_linux = verify_instance(
                    "nova",
                    config_root=cfg_root,
                    check_acp=False,
                    check_mcp=False,
                    check_versions=False,
                    timeout_s=1.0,
                    platform_override="linux",
                )
            linux_names = {c.name for c in report_linux.checks}
            self.assertNotIn("node_bin", linux_names)
            self.assertNotIn("node_runtime", linux_names)

            # 4. Explicit executable workiq_bin bypasses Node + npm completely.
            explicit_bin = root / "bin" / "workiq"
            explicit_bin.parent.mkdir(parents=True)
            explicit_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            explicit_bin.chmod(0o755)
            native_bin.unlink()
            linux_native_bin.unlink()
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/global/node"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\nworkiq_bin = {json.dumps(str(explicit_bin))}\n',
                encoding="utf-8",
            )
            with patch("agent_pack.apply.resolve_trusted_node", side_effect=AssertionError("Node must not be probed for explicit workiq_bin")), \
                 patch("agent_pack.apply.subprocess.run", side_effect=AssertionError("npm must not be invoked for explicit workiq_bin")):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            parsed_exp = plistlib.loads((svc_dir / "io.constellation.nova-workiq-mcp-bridge.plist").read_bytes())
            self.assertIn(str(explicit_bin), parsed_exp["ProgramArguments"])
            report_exp = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="macos",
            )
            exp_names = {c.name for c in report_exp.checks}
            self.assertNotIn("node_bin", exp_names)
            self.assertNotIn("node_runtime", exp_names)

    def test_workiq_non_executable_or_missing_native_bin_does_not_bypass_node(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "svc"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")

            # 1. Non-executable sibling native binary (mode 0o644) must NOT bypass Node.
            non_exec_sibling = ai_home / "tools" / "workiq-mcp" / "node_modules" / "@microsoft" / "workiq" / "bin" / "osx-arm64" / "workiq"
            non_exec_sibling.parent.mkdir(parents=True)
            non_exec_sibling.write_text("#!/bin/sh\n", encoding="utf-8")
            non_exec_sibling.chmod(0o644)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            base_toml = (
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = true\n\n'
            )
            (inst_cfg / "local.toml").write_text(
                base_toml + '[integrations.workiq_config]\nmanage_service = true\n',
                encoding="utf-8",
            )
            with patch("agent_pack.apply.py_platform.machine", return_value="arm64"), \
                 patch("agent_pack.apply.resolve_trusted_node", return_value=None), \
                 self.assertRaises(RuntimeError):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )

            # 2. Missing, directory, or non-executable explicit workiq_bin must NOT bypass Node.
            non_exec_explicit = root / "not-exec-workiq"
            non_exec_explicit.write_text("#!/bin/sh\n", encoding="utf-8")
            non_exec_explicit.chmod(0o644)
            dir_explicit = root / "workiq-dir"
            dir_explicit.mkdir()
            for bad_bin in ("/nonexistent/workiq", str(non_exec_explicit), str(dir_explicit)):
                (inst_cfg / "local.toml").write_text(
                    base_toml + f'[integrations.workiq_config]\nmanage_service = true\nworkiq_bin = {json.dumps(bad_bin)}\n',
                    encoding="utf-8",
                )
                with patch("agent_pack.apply.py_platform.machine", return_value="arm64"), \
                     patch("agent_pack.apply.resolve_trusted_node", return_value=None), \
                     self.assertRaises(RuntimeError):
                    apply_instance(
                        "nova",
                        config_root=cfg_root,
                        service_dir=svc_dir,
                        manage_services=False,
                        use_live_cli=False,
                        run_npm=False,
                        agent_pack_bin="/usr/local/bin/agent-pack",
                        platform_override="macos",
                    )

    def test_verify_scopes_node_bin_check_to_enabled_node_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root = root / "ai", root / "vigil", root / "cfg"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)

            base = (
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/global/node"\n\n'
            )

            # 1. No Node sidecars enabled -> unused [tools].node_bin must not fail verify.
            (inst_cfg / "local.toml").write_text(base + '[integrations]\nworkiq = false\n', encoding="utf-8")
            r_none = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            self.assertNotIn("node_bin", {c.name for c in r_none.checks})
            self.assertNotIn("node_runtime", {c.name for c in r_none.checks})

            # 2. Unmanaged WorkIQ -> unused node_bin must not fail verify.
            (inst_cfg / "local.toml").write_text(
                base + '[integrations]\nworkiq = true\n\n[integrations.workiq_config]\nmanage_service = false\nnode_bin = "/deleted/wiq/node"\n',
                encoding="utf-8",
            )
            r_unmanaged = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            self.assertNotIn("node_bin", {c.name for c in r_unmanaged.checks})
            self.assertNotIn("node_runtime", {c.name for c in r_unmanaged.checks})

            # 3. Managed WorkIQ WITHOUT native binary (uses workiq.js) -> missing node_bin MUST fail unified node_runtime.
            (inst_cfg / "local.toml").write_text(
                base + '[integrations]\nworkiq = true\n\n[integrations.workiq_config]\nmanage_service = true\nnode_bin = "/deleted/wiq/node"\n',
                encoding="utf-8",
            )
            r_js = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            names_js = [c.name for c in r_js.checks]
            self.assertNotIn("node_bin", names_js)
            self.assertEqual(names_js.count("node_runtime"), 1)
            by_js = {c.name: c for c in r_js.checks}
            self.assertFalse(by_js["node_runtime"].ok)
            self.assertIn("[integrations.workiq_config].node_bin", by_js["node_runtime"].detail)
            self.assertIn("/deleted/wiq/node", by_js["node_runtime"].detail)

    def test_workiq_tokens_file_default_omitted_preserves_single_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root = root / "ai", root / "vigil", root / "cfg"
            mac_svc, lin_svc, win_svc = root / "svc-mac", root / "svc-lin", root / "svc-win"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            (vigil_home / "secrets").mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text("[daemon]\ninterval = 3600\n", encoding="utf-8")

            explicit_bin = root / "bin" / "workiq"
            explicit_bin.parent.mkdir(parents=True)
            explicit_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            explicit_bin.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\n'
                f'workiq_bin = {json.dumps(str(explicit_bin))}\n',
                encoding="utf-8",
            )

            expected_tok = str(ai_home / "secrets" / "workiq-bridge-token")
            apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=mac_svc,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="macos",
            )
            mac_argv = plistlib.loads((mac_svc / "io.constellation.nova-workiq-mcp-bridge.plist").read_bytes())["ProgramArguments"]
            self.assertIn("--token-file", mac_argv)
            self.assertEqual(mac_argv[mac_argv.index("--token-file") + 1], expected_tok)
            self.assertNotIn("--tokens-file", mac_argv)

            apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=lin_svc,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="linux",
            )
            lin_unit = (lin_svc / "agent-pack-nova-workiq-mcp.service").read_text(encoding="utf-8")
            self.assertIn("--token-file", lin_unit)
            self.assertIn(expected_tok, lin_unit)
            self.assertNotIn("--tokens-file", lin_unit)

            explicit_win_bin = root / "bin" / "workiq.exe"
            explicit_win_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            explicit_win_bin.chmod(0o755)
            (inst_cfg / "local.toml").write_text(
                (inst_cfg / "local.toml").read_text(encoding="utf-8").replace(
                    json.dumps(str(explicit_bin)), json.dumps(str(explicit_win_bin))
                ),
                encoding="utf-8",
            )
            apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=win_svc,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="windows",
            )
            win_cmd = (win_svc / "agent-pack-nova-workiq-mcp.cmd").read_text(encoding="utf-8")
            self.assertIn('"--token-file"', win_cmd)
            self.assertNotIn('"--tokens-file"', win_cmd)

            rep = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            self.assertNotIn("workiq_tokens_file", {c.name for c in rep.checks})

    def test_workiq_tokens_file_renders_across_platforms_and_verifies_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "home"
            ai_home, vigil_home, cfg_root = root / "ai", root / "vigil", root / "cfg"
            mac_svc, lin_svc, win_svc = root / "svc-mac", root / "svc-lin", root / "svc-win"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            (vigil_home / "secrets").mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text("[daemon]\ninterval = 3600\n", encoding="utf-8")

            # Pre-seed instance token/auth so we confirm apply preserves it rather than rotating.
            (ai_home / "secrets" / "workiq-bridge-token").write_text("primary-secret-token\n", encoding="utf-8")
            (ai_home / "secrets" / "workiq-bridge-token").chmod(0o600)
            (ai_home / "secrets" / "workiq-bridge-auth").write_bytes(b"Bearer primary-secret-token")
            (ai_home / "secrets" / "workiq-bridge-auth").chmod(0o600)

            tokens_path = fake_home / "Application Support" / "WorkIQBridge" / "tokens.toml"
            tokens_path.parent.mkdir(parents=True)
            tokens_path.write_text(
                '[tokens.primary]\n'
                f'token_file = {json.dumps(str(ai_home / "secrets" / "workiq-bridge-token"))}\n'
                'preset = "all"\n\n'
                '[tokens.readonly]\n'
                'token_file = "readonly-token"\n'
                'allow_tools = ["read-only"]\n',
                encoding="utf-8",
            )
            tokens_path.chmod(0o600)

            explicit_bin = root / "bin" / "workiq"
            explicit_bin.parent.mkdir(parents=True)
            explicit_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            explicit_bin.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\n'
                f'workiq_bin = {json.dumps(str(explicit_bin))}\n'
                f'tokens_file = "~/Application Support/WorkIQBridge/tokens.toml"\n',
                encoding="utf-8",
            )

            with patch.dict("os.environ", {"HOME": str(fake_home)}):
                # 1. macOS LaunchAgent renders --tokens-file (expanded) and omits --token-file.
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=mac_svc,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
                mac_plist = mac_svc / "io.constellation.nova-workiq-mcp-bridge.plist"
                mac_argv = plistlib.loads(mac_plist.read_bytes())["ProgramArguments"]
                self.assertIn("--tokens-file", mac_argv)
                self.assertEqual(mac_argv[mac_argv.index("--tokens-file") + 1], str(tokens_path))
                self.assertNotIn("--token-file", mac_argv)
                # Instance's own bearer auth is preserved and synced to Vigil.
                self.assertEqual((ai_home / "secrets" / "workiq-bridge-auth").read_bytes(), b"Bearer primary-secret-token")
                self.assertEqual((vigil_home / "secrets" / "workiq-bridge-auth").read_bytes(), b"Bearer primary-secret-token")

                # 2. Linux systemd unit renders quoted --tokens-file and omits --token-file.
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=lin_svc,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
                lin_unit = (lin_svc / "agent-pack-nova-workiq-mcp.service").read_text(encoding="utf-8")
                self.assertIn("--tokens-file", lin_unit)
                self.assertIn(str(tokens_path), lin_unit)
                self.assertNotIn("--token-file", lin_unit)

                # 3. Windows .cmd script renders --tokens-file and omits --token-file.
                explicit_win_bin = root / "bin" / "workiq.exe"
                explicit_win_bin.write_text("#!/bin/sh\n", encoding="utf-8")
                explicit_win_bin.chmod(0o755)
                orig_toml = (inst_cfg / "local.toml").read_text(encoding="utf-8")
                (inst_cfg / "local.toml").write_text(
                    orig_toml.replace(json.dumps(str(explicit_bin)), json.dumps(str(explicit_win_bin))),
                    encoding="utf-8",
                )
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=win_svc,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="windows",
                )
                (inst_cfg / "local.toml").write_text(orig_toml, encoding="utf-8")
                win_cmd = (win_svc / "agent-pack-nova-workiq-mcp.cmd").read_text(encoding="utf-8")
                self.assertIn('"--tokens-file"', win_cmd)
                self.assertIn(f'"{tokens_path}"', win_cmd)
                self.assertNotIn('"--token-file"', win_cmd)

                # 4. check_workiq_service passes on both macOS and Linux, and flags stale --token-file.
                local = load_local_config(inst_cfg / "local.toml")
                mac_svc_res = check_workiq_service(local, service_dir=mac_svc, platform_override="macos")
                assert mac_svc_res is not None
                self.assertTrue(mac_svc_res["ok"])
                self.assertIn("--tokens-file", mac_svc_res["detail"])

                lin_svc_res = check_workiq_service(local, service_dir=lin_svc, platform_override="linux")
                assert lin_svc_res is not None
                self.assertTrue(lin_svc_res["ok"])
                self.assertIn("--tokens-file", lin_svc_res["detail"])

                # Simulate stale plist with --token-file -> check_workiq_service flags it clearly.
                stale_plist = plistlib.loads(mac_plist.read_bytes())
                stale_plist["ProgramArguments"] = [
                    a if a != "--tokens-file" else "--token-file" for a in stale_plist["ProgramArguments"]
                ]
                mac_plist.write_bytes(plistlib.dumps(stale_plist))
                stale_res = check_workiq_service(local, service_dir=mac_svc, platform_override="macos")
                assert stale_res is not None
                self.assertFalse(stale_res["ok"])
                self.assertIn("--token-file", stale_res["detail"])

                # 5. verify_instance passes workiq_tokens_file AND authenticates MCP probe with instance auth file.
                seen_auth_headers: list[str] = []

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

                def _fake_urlopen(req, **_kw):
                    if req.full_url.endswith("/mcp"):
                        seen_auth_headers.append(req.headers.get("Authorization", ""))
                        return _FakeResp({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "fetch"}]}})
                    return _FakeResp({"status": "ok", "upstream_ready": True, "scoped_tokens_count": 1})

                with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
                    rep = verify_instance(
                        "nova",
                        config_root=cfg_root,
                        check_acp=False,
                        check_mcp=True,
                        check_versions=False,
                        timeout_s=1.0,
                        platform_override="linux",
                    )
                by_name = {c.name: c for c in rep.checks}
                self.assertTrue(by_name["workiq_tokens_file"].ok)
                self.assertTrue(by_name["mcp:workiq"].ok)
                self.assertEqual(seen_auth_headers, ["Bearer primary-secret-token"])

    def test_workiq_tokens_file_validation_permissions_missing_and_syntax_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "svc"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text("[daemon]\ninterval = 3600\n", encoding="utf-8")

            explicit_bin = root / "bin" / "workiq"
            explicit_bin.parent.mkdir(parents=True)
            explicit_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            explicit_bin.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            base_toml = (
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\n'
                f'workiq_bin = {json.dumps(str(explicit_bin))}\n'
            )

            # 1. Invalid values (empty, whitespace, traversal, relative, control chars, directory) fail preflight & verify.
            bad_dir = root / "tokens-dir"
            bad_dir.mkdir()
            for bad_val in ("", "   ", "relative/tokens.toml", "/tmp/../etc/tokens.toml", "/tmp/bad\ntokens.toml", str(bad_dir)):
                (inst_cfg / "local.toml").write_text(
                    base_toml + f"tokens_file = {json.dumps(bad_val)}\n",
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError):
                    apply_instance(
                        "nova",
                        config_root=cfg_root,
                        service_dir=svc_dir,
                        manage_services=False,
                        use_live_cli=False,
                        run_npm=False,
                        agent_pack_bin="/usr/local/bin/agent-pack",
                        platform_override="linux",
                    )
                rep_bad = verify_instance(
                    "nova",
                    config_root=cfg_root,
                    check_acp=False,
                    check_mcp=False,
                    check_versions=False,
                    timeout_s=1.0,
                    platform_override="linux",
                )
                by_bad = {c.name: c for c in rep_bad.checks}
                self.assertFalse(by_bad["workiq_tokens_file"].ok)
                self.assertFalse(by_bad["workiq_tokens_file"].optional)

            # 2. Missing tokens_file -> apply emits note, verify fails clearly.
            missing_path = root / "missing-tokens.toml"
            (inst_cfg / "local.toml").write_text(
                base_toml + f"tokens_file = {json.dumps(str(missing_path))}\n",
                encoding="utf-8",
            )
            res_missing = apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=svc_dir,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="linux",
            )
            self.assertTrue(any("does not exist yet" in n for n in res_missing.notes))
            rep_missing = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            by_missing = {c.name: c for c in rep_missing.checks}
            self.assertFalse(by_missing["workiq_tokens_file"].ok)
            self.assertIn("does not exist", by_missing["workiq_tokens_file"].detail)

            # 3. World-readable tokens_file on POSIX -> apply notes warning, verify fails with chmod 600 remedy.
            if os.name == "posix":
                loose_path = root / "loose-tokens.toml"
                loose_path.write_text('[tokens.primary]\ntoken_file = "tok"\npreset = "all"\n', encoding="utf-8")
                loose_path.chmod(0o644)
                (inst_cfg / "local.toml").write_text(
                    base_toml + f"tokens_file = {json.dumps(str(loose_path))}\n",
                    encoding="utf-8",
                )
                res_loose = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
                self.assertTrue(any("overly permissive" in n for n in res_loose.notes))
                rep_loose = verify_instance(
                    "nova",
                    config_root=cfg_root,
                    check_acp=False,
                    check_mcp=False,
                    check_versions=False,
                    timeout_s=1.0,
                    platform_override="linux",
                )
                by_loose = {c.name: c for c in rep_loose.checks}
                self.assertFalse(by_loose["workiq_tokens_file"].ok)
                self.assertIn("0644", by_loose["workiq_tokens_file"].detail)
                self.assertIn("chmod 600", by_loose["workiq_tokens_file"].remedy)

                # Tightening to 0600 makes verify pass immediately.
                loose_path.chmod(0o600)
                rep_tight = verify_instance(
                    "nova",
                    config_root=cfg_root,
                    check_acp=False,
                    check_mcp=False,
                    check_versions=False,
                    timeout_s=1.0,
                    platform_override="linux",
                )
                by_tight = {c.name: c for c in rep_tight.checks}
                self.assertTrue(by_tight["workiq_tokens_file"].ok)

            # 4. Invalid TOML tokens_file -> verify fails cleanly without echoing raw contents.
            broken_path = root / "broken-tokens.toml"
            broken_path.write_text('not = [valid\nsecret = "SUPER_SECRET_DO_NOT_LEAK"\n', encoding="utf-8")
            broken_path.chmod(0o600)
            (inst_cfg / "local.toml").write_text(
                base_toml + f"tokens_file = {json.dumps(str(broken_path))}\n",
                encoding="utf-8",
            )
            rep_broken = verify_instance(
                "nova",
                config_root=cfg_root,
                check_acp=False,
                check_mcp=False,
                check_versions=False,
                timeout_s=1.0,
                platform_override="linux",
            )
            by_broken = {c.name: c for c in rep_broken.checks}
            self.assertFalse(by_broken["workiq_tokens_file"].ok)
            self.assertIn("not valid TOML", by_broken["workiq_tokens_file"].detail)
            self.assertNotIn("SUPER_SECRET_DO_NOT_LEAK", by_broken["workiq_tokens_file"].detail)

            # 5. Node.js (workiq.js) fallback branch also renders --tokens-file cleanly when native binary absent.
            node_bin = root / "node22" / "bin" / "node"
            node_bin.parent.mkdir(parents=True)
            node_bin.write_text("#!/bin/sh\necho v22.23.4\n", encoding="utf-8")
            node_bin.chmod(0o755)
            good_path = root / "good-tokens.toml"
            good_path.write_text('[tokens.primary]\ntoken_file = "tok"\npreset = "all"\n', encoding="utf-8")
            good_path.chmod(0o600)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = {json.dumps(str(node_bin))}\n\n'
                f'[integrations]\nworkiq = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\n'
                f'tokens_file = {json.dumps(str(good_path))}\n',
                encoding="utf-8",
            )
            apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=svc_dir,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="macos",
            )
            node_argv = plistlib.loads((svc_dir / "io.constellation.nova-workiq-mcp-bridge.plist").read_bytes())["ProgramArguments"]
            self.assertIn("--tokens-file", node_argv)
            self.assertEqual(node_argv[node_argv.index("--tokens-file") + 1], str(good_path))
            self.assertNotIn("--token-file", node_argv)
            self.assertIn(str(node_bin), node_argv)


if __name__ == "__main__":
    unittest.main()
