"""Tests for declarative [integrations] reach = true support (direct and http-adapter modes)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from agent_pack.apply import _build_sidecar_defs, apply_instance
from agent_pack.pack import LocalConfig, load_local_config, load_pack, render_pack
from agent_pack.verify import verify_instance

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_fake_reach_bin(path: Path) -> Path:
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o755)
    return path


def _make_instance_dirs(tmp: Path, slug: str = "soren") -> tuple[Path, Path, Path]:
    cfg_root = tmp / "config"
    inst_home = tmp / "instance"
    vigil_home = tmp / "vigil"
    (cfg_root / slug).mkdir(parents=True)
    (inst_home / "engine").mkdir(parents=True)
    (inst_home / "secrets").mkdir(parents=True)
    vigil_home.mkdir(parents=True)
    (inst_home / "config.json").write_text(
        json.dumps({"revision": 1, "config": {"name": slug.title(), "tool_connections": []}}, indent=2),
        encoding="utf-8",
    )
    (inst_home / "engine" / "runtime.json").write_text(
        json.dumps({"trusted_mcp_readonly_urls": [], "allowed_mcp_mutations": []}, indent=2),
        encoding="utf-8",
    )
    return cfg_root, inst_home, vigil_home


class ReachIntegrationTests(unittest.TestCase):
    def test_auto_mode_picks_direct_for_loopback_http_link(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "soren")
            link_file = tmp / "soren-link.json"
            link_file.write_text(
                json.dumps({"url": "http://127.0.0.1:7331", "token": "soren-secret-tok"}),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(link_file, 0o600)

            local_toml = cfg_root / "soren" / "local.toml"
            local_toml.write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f"[instance]\n"
                f'slug = "soren"\n'
                f'name = "Soren"\n'
                f'agent_instance_home = "{inst_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f"[owner]\n"
                f'name = "Brian"\n\n'
                f"[integrations]\n"
                f"workiq = false\n"
                f"reach = true\n\n"
                f"[integrations.reach_config]\n"
                f'mode = "auto"\n'
                f'link_file = "{link_file}"\n',
                encoding="utf-8",
            )

            res = apply_instance(
                "soren",
                config_root=cfg_root,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                platform_override="macos",
            )
            self.assertEqual(res.slug, "soren")

            # Auth secret synced directly from link_file token (0600, no trailing newline)
            auth_path = inst_home / "secrets" / "reach-auth"
            self.assertEqual(auth_path.read_text(encoding="utf-8"), "Bearer soren-secret-tok")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(auth_path.stat().st_mode), 0o600)

            # Tool connection points directly at loopback Reach /mcp
            cfg = json.loads((inst_home / "config.json").read_text(encoding="utf-8"))["config"]
            reach_conns = [c for c in cfg["tool_connections"] if c["name"] == "amplifier-reach"]
            self.assertEqual(len(reach_conns), 1)
            self.assertEqual(reach_conns[0]["url"], "http://127.0.0.1:7331/mcp")
            self.assertEqual(reach_conns[0]["header_secrets"], {"Authorization": "reach-auth"})
            self.assertTrue(reach_conns[0]["optional"])

            # Runtime trust + pre-approved mutations populated for direct URL
            rt = json.loads((inst_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:7331/mcp", rt["trusted_mcp_readonly_urls"])
            for tool in ("amplifier_reach_methods", "amplifier_reach_call", "amplifier_reach_interrupt"):
                self.assertIn(f"http://127.0.0.1:7331/mcp#{tool}", rt["allowed_mcp_mutations"])

            # Direct mode spawns NO extra sidecar daemon
            local = load_local_config(local_toml)
            rendered = render_pack(load_pack(REPO_ROOT / "packs/microsoft"), local)
            defs = _build_sidecar_defs(local, rendered, "macos")
            self.assertNotIn("reach", defs)

    def test_auto_mode_picks_http_adapter_for_remote_tls_link(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "clu")
            fake_reach = _make_fake_reach_bin(tmp / "amplifier-reach")
            link_file = tmp / "clu-link.json"
            link_file.write_text(
                json.dumps({
                    "url": "https://100.87.179.96:7331",
                    "token": "clu-remote-tok",
                    "tls_cert_sha256": "deadbeef",
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(link_file, 0o600)

            local_toml = cfg_root / "clu" / "local.toml"
            local_toml.write_text(
                f'pack = "packs/google-workspace"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f"[instance]\n"
                f'slug = "clu"\n'
                f'name = "CLU"\n'
                f'agent_instance_home = "{inst_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f"[owner]\n"
                f'name = "Brian"\n\n'
                f"[policy]\n"
                f'approval_policy = "auto"\n\n'
                f"[integrations]\n"
                f"google_workspace = false\n"
                f"reach = true\n\n"
                f"[integrations.reach_config]\n"
                f'mode = "auto"\n'
                f"port = 7335\n"
                f'link_file = "{link_file}"\n'
                f'reach_bin = "{fake_reach}"\n',
                encoding="utf-8",
            )

            apply_instance(
                "clu",
                config_root=cfg_root,
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                platform_override="linux",
            )

            # Provisioned loopback bearer token + auth secret
            tok = (inst_home / "secrets" / "reach-mcp-token").read_text(encoding="utf-8").strip()
            self.assertGreaterEqual(len(tok), 32)
            self.assertEqual((inst_home / "secrets" / "reach-auth").read_text(encoding="utf-8"), f"Bearer {tok}")

            # Tool connection points at local adapter http://127.0.0.1:7335/mcp
            cfg = json.loads((inst_home / "config.json").read_text(encoding="utf-8"))["config"]
            reach_conns = [c for c in cfg["tool_connections"] if c["name"] == "amplifier-reach"]
            self.assertEqual(len(reach_conns), 1)
            self.assertEqual(reach_conns[0]["url"], "http://127.0.0.1:7335/mcp")

            # Runtime trust + mutations target adapter URL
            rt = json.loads((inst_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:7335/mcp", rt["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:7335/mcp#amplifier_reach_call", rt["allowed_mcp_mutations"])

            # Sidecar service def runs amplifier-reach mcp --http
            local = load_local_config(local_toml)
            rendered = render_pack(load_pack(REPO_ROOT / "packs/google-workspace"), local)
            defs = _build_sidecar_defs(local, rendered, "linux")
            self.assertIn("reach", defs)
            svc = defs["reach"]
            self.assertEqual(svc.name, "agent-pack-clu-reach-mcp")
            self.assertEqual(
                svc.argv,
                [
                    str(fake_reach),
                    "--connection-file",
                    str(link_file),
                    "mcp",
                    "--http",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "7335",
                    "--token-file",
                    str(inst_home / "secrets" / "reach-mcp-token"),
                ],
            )

    def test_direct_mode_refuses_remote_or_localhost_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pack = load_pack(REPO_ROOT / "packs/personal-assistant")
            for bad_url in ("https://100.87.179.96:7331", "http://localhost:7331"):
                link_file = tmp / "link.json"
                link_file.write_text(json.dumps({"url": bad_url, "token": "tok"}), encoding="utf-8")
                local = LocalConfig(
                    slug="test",
                    instance_name="Test",
                    pack="packs/personal-assistant",
                    repo_path=REPO_ROOT,
                    agent_instance_home=tmp / "inst",
                    vigil_home=tmp / "vigil",
                    slack_home=None,
                    owner_name="Owner",
                    owner_email="",
                    timezone="America/Los_Angeles",
                    sync_interval_seconds=1800,
                    integrations={
                        "reach": True,
                        "reach_config": {"mode": "direct", "link_file": str(link_file)},
                    },
                )
                with self.assertRaises(ValueError):
                    render_pack(pack, local)

    def test_missing_link_file_or_bad_mode_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pack = load_pack(REPO_ROOT / "packs/personal-assistant")
            for rcfg in (
                {"mode": "auto"},  # missing link_file
                {"mode": "bogus", "link_file": str(tmp / "x.json")},
                {"mode": "auto", "port": 99999, "link_file": str(tmp / "x.json")},
                {"mode": "direct", "link_file": str(tmp / "missing.json")},
            ):
                local = LocalConfig(
                    slug="test",
                    instance_name="Test",
                    pack="packs/personal-assistant",
                    repo_path=REPO_ROOT,
                    agent_instance_home=tmp / "inst",
                    vigil_home=tmp / "vigil",
                    slack_home=None,
                    owner_name="Owner",
                    owner_email="",
                    timezone="America/Los_Angeles",
                    sync_interval_seconds=1800,
                    integrations={"reach": True, "reach_config": rcfg},
                )
                with self.assertRaises(ValueError):
                    render_pack(pack, local)

    def test_disabling_reach_revokes_mutations_and_ask_policy_omits_grants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "soren")
            link_file = tmp / "soren-link.json"
            link_file.write_text(
                json.dumps({"url": "http://127.0.0.1:7331", "token": "tok"}),
                encoding="utf-8",
            )
            local_toml = cfg_root / "soren" / "local.toml"
            base = (
                f'pack = "packs/personal-assistant"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f"[instance]\n"
                f'slug = "soren"\n'
                f'name = "Soren"\n'
                f'agent_instance_home = "{inst_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f"[owner]\n"
                f'name = "Brian"\n\n'
                f"[policy]\n"
                f'approval_policy = "{{policy}}"\n\n'
                f"[integrations]\n"
                f"reach = {{reach}}\n\n"
                f"[integrations.reach_config]\n"
                f'link_file = "{link_file}"\n'
            )

            # 1. auto + reach=true -> grants present
            local_toml.write_text(base.format(policy="auto", reach="true"), encoding="utf-8")
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            rt = json.loads((inst_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:7331/mcp#amplifier_reach_call", rt["allowed_mcp_mutations"])

            # 2. ask + reach=true -> mutations revoked
            local_toml.write_text(base.format(policy="ask", reach="true"), encoding="utf-8")
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            rt_ask = json.loads((inst_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertNotIn("http://127.0.0.1:7331/mcp#amplifier_reach_call", rt_ask["allowed_mcp_mutations"])

            # 3. auto + reach=false -> tool_connection removed
            local_toml.write_text(base.format(policy="auto", reach="false"), encoding="utf-8")
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            cfg = json.loads((inst_home / "config.json").read_text(encoding="utf-8"))["config"]
            self.assertEqual([c for c in cfg["tool_connections"] if c["name"] == "amplifier-reach"], [])

    def test_verify_probes_reach_with_reach_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "soren")
            link_file = tmp / "soren-link.json"
            link_file.write_text(
                json.dumps({"url": "http://127.0.0.1:7331", "token": "tok"}),
                encoding="utf-8",
            )
            local_toml = cfg_root / "soren" / "local.toml"
            local_toml.write_text(
                f'pack = "packs/personal-assistant"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f"[instance]\n"
                f'slug = "soren"\n'
                f'name = "Soren"\n'
                f'agent_instance_home = "{inst_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f"[owner]\n"
                f'name = "Brian"\n\n'
                f"[integrations]\n"
                f"reach = true\n\n"
                f"[integrations.reach_config]\n"
                f'link_file = "{link_file}"\n',
                encoding="utf-8",
            )
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)

            probed: list[tuple[str, str, Path]] = []

            def fake_probe(name: str, url: str, auth_path: Path, **_kwargs):
                from agent_pack.verify import CheckResult

                probed.append((name, url, auth_path))
                return CheckResult(name=f"mcp:{name}", ok=True, detail="mocked")

            with patch("agent_pack.verify._probe_mcp_endpoint", side_effect=fake_probe):
                verify_instance(
                    "soren",
                    config_root=cfg_root,
                    check_acp=False,
                    check_mcp=True,
                )
            self.assertEqual(probed, [("amplifier-reach", "http://127.0.0.1:7331/mcp", inst_home / "secrets" / "reach-auth")])

    def test_sync_preserves_unmanaged_manual_reach_connection_when_reach_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "soren")
            # Pre-existing manual amplifier-reach connection (before migration)
            (inst_home / "config.json").write_text(
                json.dumps({
                    "revision": 1,
                    "config": {
                        "name": "Soren",
                        "tool_connections": [{
                            "name": "amplifier-reach",
                            "url": "http://127.0.0.1:7331/mcp",
                            "header_secrets": {"Authorization": "reach-auth"},
                            "optional": True,
                        }],
                    },
                }, indent=2),
                encoding="utf-8",
            )
            local_toml = cfg_root / "soren" / "local.toml"
            local_toml.write_text(
                f'pack = "packs/personal-assistant"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f"[instance]\n"
                f'slug = "soren"\n'
                f'name = "Soren"\n'
                f'agent_instance_home = "{inst_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f"[owner]\n"
                f'name = "Brian"\n\n'
                f"[integrations]\n"
                f"reach = false\n",
                encoding="utf-8",
            )
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            cfg = json.loads((inst_home / "config.json").read_text(encoding="utf-8"))["config"]
            names = [c["name"] for c in cfg["tool_connections"]]
            self.assertIn("amplifier-reach", names)

    def test_mode_roundtrip_reconciles_auth_cleans_service_and_readonly_urls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "clu")
            svc_dir = tmp / "services"
            fake_reach = _make_fake_reach_bin(tmp / "amplifier-reach")
            remote_link = tmp / "remote-link.json"
            remote_link.write_text(
                json.dumps({"url": "https://100.87.179.96:7331", "token": "remote-tok"}),
                encoding="utf-8",
            )
            local_link = tmp / "local-link.json"
            local_link.write_text(
                json.dumps({"url": "http://127.0.0.1:7331", "token": "local-direct-tok"}),
                encoding="utf-8",
            )
            local_toml = cfg_root / "clu" / "local.toml"

            def _write_cfg(link: Path, enabled: bool = True) -> None:
                local_toml.write_text(
                    f'pack = "packs/personal-assistant"\n'
                    f'repo_path = "{REPO_ROOT}"\n\n'
                    f"[instance]\n"
                    f'slug = "clu"\n'
                    f'name = "CLU"\n'
                    f'agent_instance_home = "{inst_home}"\n'
                    f'vigil_home = "{vigil_home}"\n\n'
                    f"[owner]\n"
                    f'name = "Brian"\n\n'
                    f"[integrations]\n"
                    f'reach = {"true" if enabled else "false"}\n\n'
                    f"[integrations.reach_config]\n"
                    f'mode = "auto"\n'
                    f"port = 7335\n"
                    f'link_file = "{link}"\n'
                    f'reach_bin = "{fake_reach}"\n',
                    encoding="utf-8",
                )

            # 1. Start in http-adapter mode
            _write_cfg(remote_link, True)
            apply_instance(
                "clu", config_root=cfg_root, service_dir=svc_dir,
                manage_services=False, use_live_cli=False, run_npm=False, platform_override="linux",
            )
            adapter_tok = (inst_home / "secrets" / "reach-mcp-token").read_text(encoding="utf-8").strip()
            self.assertEqual((inst_home / "secrets" / "reach-auth").read_text(encoding="utf-8"), f"Bearer {adapter_tok}")
            self.assertTrue((svc_dir / "agent-pack-clu-reach-mcp.service").is_file())
            rt1 = json.loads((inst_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:7335/mcp", rt1["trusted_mcp_readonly_urls"])

            # 2. Switch to direct mode -> auth becomes direct token, adapter unit removed, old readonly URL revoked
            _write_cfg(local_link, True)
            apply_instance(
                "clu", config_root=cfg_root, service_dir=svc_dir,
                manage_services=False, use_live_cli=False, run_npm=False, platform_override="linux",
            )
            self.assertEqual((inst_home / "secrets" / "reach-auth").read_text(encoding="utf-8"), "Bearer local-direct-tok")
            self.assertFalse((svc_dir / "agent-pack-clu-reach-mcp.service").is_file())
            rt2 = json.loads((inst_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertNotIn("http://127.0.0.1:7335/mcp", rt2["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:7331/mcp", rt2["trusted_mcp_readonly_urls"])

            # 3. Switch back to http-adapter -> auth reconciled back to adapter token!
            _write_cfg(remote_link, True)
            apply_instance(
                "clu", config_root=cfg_root, service_dir=svc_dir,
                manage_services=False, use_live_cli=False, run_npm=False, platform_override="linux",
            )
            self.assertEqual((inst_home / "secrets" / "reach-auth").read_text(encoding="utf-8"), f"Bearer {adapter_tok}")
            self.assertTrue((svc_dir / "agent-pack-clu-reach-mcp.service").is_file())

    def test_preflight_rejects_relative_link_nonstring_json_and_missing_adapter_link(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "clu")
            fake_reach = _make_fake_reach_bin(tmp / "amplifier-reach")
            local_toml = cfg_root / "clu" / "local.toml"

            # Relative link_file rejected
            local_toml.write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "clu"\nname = "CLU"\n'
                f'agent_instance_home = "{inst_home}"\nvigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Brian"\n\n[integrations]\nreach = true\n\n'
                f'[integrations.reach_config]\nlink_file = "relative/link.json"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                apply_instance("clu", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)

            # Non-string token rejected before touching config.json
            bad_link = tmp / "bad-link.json"
            bad_link.write_text(json.dumps({"url": "https://100.87.179.96:7331", "token": 12345}), encoding="utf-8")
            local_toml.write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "clu"\nname = "CLU"\n'
                f'agent_instance_home = "{inst_home}"\nvigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Brian"\n\n[integrations]\nreach = true\n\n'
                f'[integrations.reach_config]\nlink_file = "{bad_link}"\nreach_bin = "{fake_reach}"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                apply_instance("clu", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            self.assertEqual(json.loads((inst_home / "config.json").read_text(encoding="utf-8"))["config"]["tool_connections"], [])

            # Missing link_file in http-adapter mode rejected before touching disk
            missing_link = tmp / "missing-link.json"
            local_toml.write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "clu"\nname = "CLU"\n'
                f'agent_instance_home = "{inst_home}"\nvigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Brian"\n\n[integrations]\nreach = true\n\n'
                f'[integrations.reach_config]\nmode = "http-adapter"\nlink_file = "{missing_link}"\nreach_bin = "{fake_reach}"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                apply_instance("clu", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            self.assertEqual(json.loads((inst_home / "config.json").read_text(encoding="utf-8"))["config"]["tool_connections"], [])

    def test_direct_to_adapter_first_transition_creates_token_and_reconciles_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "soren")
            fake_reach = _make_fake_reach_bin(tmp / "amplifier-reach")
            local_link = tmp / "local-link.json"
            local_link.write_text(json.dumps({"url": "http://127.0.0.1:7331", "token": "direct-only-tok"}), encoding="utf-8")
            remote_link = tmp / "remote-link.json"
            remote_link.write_text(json.dumps({"url": "https://100.87.179.96:7331", "token": "remote-tok"}), encoding="utf-8")
            local_toml = cfg_root / "soren" / "local.toml"

            # 1. Start directly in direct mode (no reach-mcp-token file created)
            local_toml.write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "soren"\nname = "Soren"\n'
                f'agent_instance_home = "{inst_home}"\nvigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Brian"\n\n[integrations]\nreach = true\n\n'
                f'[integrations.reach_config]\nmode = "auto"\nport = 7335\n'
                f'link_file = "{local_link}"\nreach_bin = "{fake_reach}"\n',
                encoding="utf-8",
            )
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            self.assertFalse((inst_home / "secrets" / "reach-mcp-token").exists())
            self.assertEqual((inst_home / "secrets" / "reach-auth").read_text(encoding="utf-8"), "Bearer direct-only-tok")

            # 2. First transition direct -> http-adapter must generate reach-mcp-token and overwrite reach-auth
            local_toml.write_text(
                local_toml.read_text(encoding="utf-8").replace(str(local_link), str(remote_link)),
                encoding="utf-8",
            )
            apply_instance("soren", config_root=cfg_root, manage_services=False, use_live_cli=False, run_npm=False)
            tok_path = inst_home / "secrets" / "reach-mcp-token"
            self.assertTrue(tok_path.is_file())
            tok = tok_path.read_text(encoding="utf-8").strip()
            self.assertGreaterEqual(len(tok), 32)
            self.assertEqual((inst_home / "secrets" / "reach-auth").read_text(encoding="utf-8"), f"Bearer {tok}")

    def test_incomplete_config_and_failed_service_cleanup_retain_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_root, inst_home, vigil_home = _make_instance_dirs(tmp, "clu")
            svc_dir = tmp / "services"
            fake_reach = _make_fake_reach_bin(tmp / "amplifier-reach")
            remote_link = tmp / "remote-link.json"
            remote_link.write_text(json.dumps({"url": "https://100.87.179.96:7331", "token": "remote-tok"}), encoding="utf-8")
            local_toml = cfg_root / "clu" / "local.toml"
            cfg_text = (
                f'pack = "packs/personal-assistant"\nrepo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "clu"\nname = "CLU"\n'
                f'agent_instance_home = "{inst_home}"\nvigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Brian"\n\n[integrations]\nreach = {{enabled}}\n\n'
                f'[integrations.reach_config]\nmode = "http-adapter"\nport = 7335\n'
                f'link_file = "{remote_link}"\nreach_bin = "{fake_reach}"\n'
            )

            # 1. Enable reach in http-adapter mode
            local_toml.write_text(cfg_text.format(enabled="true"), encoding="utf-8")
            apply_instance(
                "clu", config_root=cfg_root, service_dir=svc_dir,
                manage_services=False, use_live_cli=False, run_npm=False, platform_override="linux",
            )
            state1 = json.loads((cfg_root / "clu" / "state.json").read_text(encoding="utf-8"))
            self.assertIn("amplifier-reach", state1["managed_tool_connections"])
            self.assertIn("reach", state1["managed_services"])

            # 2. Disable reach while live config times out AND systemd --user is unavailable
            local_toml.write_text(cfg_text.format(enabled="false"), encoding="utf-8")
            with (
                patch("agent_pack.apply._get_live_instance_config", return_value={"_timeout": True}),
                patch("agent_pack.services._systemd_user_available", return_value=False),
            ):
                res = apply_instance(
                    "clu", config_root=cfg_root, service_dir=svc_dir,
                    manage_services=True, use_live_cli=True, run_npm=False, platform_override="linux",
                )
            self.assertTrue(res.incomplete)
            state2 = json.loads((cfg_root / "clu" / "state.json").read_text(encoding="utf-8"))
            # Ownership of BOTH the surviving tool connection AND the unremoved service is retained for retry
            self.assertIn("amplifier-reach", state2["managed_tool_connections"])
            self.assertIn("reach", state2["managed_services"])
            self.assertTrue((svc_dir / "agent-pack-clu-reach-mcp.service").is_file())

    def test_indeterminate_service_probe_errors_retain_ownership_across_platforms(self) -> None:
        from subprocess import CompletedProcess
        from agent_pack.services import ServiceDef, reconcile_services

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sync_def = ServiceDef(
                name="agent-pack-sync-clu",
                macos_label="io.constellation.agent-pack-sync.clu",
                argv=["/usr/bin/true"],
                workdir=tmp,
                env={},
                log_dir=tmp,
                log_prefix="sync",
                interval_seconds=1800,
            )
            removed = {"reach": {"name": "agent-pack-clu-reach-mcp", "macos_label": "io.constellation.clu-reach-mcp"}}

            # 1. macOS: launchctl bootout fails + launchctl print returns permission error -> retain ownership
            mac_dir = tmp / "mac"
            mac_dir.mkdir()
            plist = mac_dir / "io.constellation.clu-reach-mcp.plist"
            plist.write_bytes(b"plist")
            with patch(
                "agent_pack.services.subprocess.run",
                return_value=CompletedProcess(args=[], returncode=1, stdout="", stderr="Permission denied"),
            ):
                failed = reconcile_services(
                    "macos", {}, sync_def, set(), mac_dir, True,
                    lambda p, d, m: False, [], [], [], removed_services=removed,
                )
            self.assertIn("reach", failed)
            self.assertTrue(plist.is_file())

            # 2. Linux: systemctl disable fails + systemctl show returns D-Bus error -> retain ownership
            lin_dir = tmp / "lin"
            lin_dir.mkdir()
            unit = lin_dir / "agent-pack-clu-reach-mcp.service"
            unit.write_text("[Unit]\n", encoding="utf-8")
            with (
                patch("agent_pack.services._systemd_user_available", return_value=True),
                patch(
                    "agent_pack.services.subprocess.run",
                    return_value=CompletedProcess(args=[], returncode=1, stdout="", stderr="Failed to connect to bus"),
                ),
            ):
                failed = reconcile_services(
                    "linux", {}, sync_def, set(), lin_dir, True,
                    lambda p, d, m: False, [], [], [], removed_services=removed,
                )
            self.assertIn("reach", failed)
            self.assertTrue(unit.is_file())

            # 3. Windows: schtasks /End fails while task is still Running -> do NOT /Delete and retain ownership
            win_dir = tmp / "win"
            win_dir.mkdir()
            cmd = win_dir / "agent-pack-clu-reach-mcp.cmd"
            cmd.write_text("@echo off\n", encoding="utf-8")
            win_calls: list[list[str]] = []

            def fake_win_run(argv, **_kwargs):
                win_calls.append(list(argv))
                if "/End" in argv:
                    return CompletedProcess(args=argv, returncode=1, stdout="", stderr="ERROR: Access is denied.")
                if "/Query" in argv:
                    return CompletedProcess(args=argv, returncode=0, stdout="TaskName: Constellation-agent-pack-clu-reach-mcp\nStatus: Running\n", stderr="")
                return CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

            with (
                patch("agent_pack.services.shutil.which", return_value="schtasks"),
                patch("agent_pack.services.subprocess.run", side_effect=fake_win_run),
            ):
                failed = reconcile_services(
                    "windows", {}, sync_def, set(), win_dir, True,
                    lambda p, d, m: False, [], [], [], removed_services=removed,
                )
            self.assertIn("reach", failed)
            self.assertTrue(cmd.is_file())
            self.assertFalse(any("/Delete" in c for c in win_calls))


if __name__ == "__main__":
    unittest.main()
