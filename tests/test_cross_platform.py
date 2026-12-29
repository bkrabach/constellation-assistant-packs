"""Cross-platform tests covering macOS, Linux/WSL, and Windows service backends."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import tempfile
import unittest

from agent_pack.apply import apply_instance
from agent_pack.platform import (
    default_agent_instance_home,
    default_config_root,
    default_service_dir,
    default_vigil_home,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class CrossPlatformTests(unittest.TestCase):
    def _seed_instance(self, root: Path, slug: str) -> tuple[Path, Path]:
        ai_home = root / "ai"
        vigil_home = root / "vigil"
        cfg_root = root / "cfg"
        (ai_home / "engine").mkdir(parents=True)
        (ai_home / "config.json").write_text(
            json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
            encoding="utf-8",
        )
        (ai_home / "engine" / "runtime.json").write_text(
            json.dumps({"trusted_mcp_readonly_urls": []}),
            encoding="utf-8",
        )
        vigil_home.mkdir(parents=True)
        (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")

        inst_cfg = cfg_root / slug
        inst_cfg.mkdir(parents=True)
        (inst_cfg / "local.toml").write_text(
            f'pack = "packs/personal-assistant"\n'
            f'repo_path = "{REPO_ROOT}"\n\n'
            f'[instance]\nslug = "{slug}"\nname = "Helper"\n'
            f'agent_instance_home = "{ai_home}"\n'
            f'vigil_home = "{vigil_home}"\n\n'
            f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
            f'[sync]\ninterval_seconds = 1800\n\n'
            f'[integrations]\nworkiq = false\n',
            encoding="utf-8",
        )
        return cfg_root, root / "services"

    def test_platform_default_paths_are_distinct_and_native(self) -> None:
        fake_home = Path("/tmp/fakehome")
        self.assertIn("Application Support", str(default_agent_instance_home("a", "macos", fake_home)))
        self.assertIn("agent-instance", str(default_agent_instance_home("a", "linux", fake_home)))
        self.assertIn("AgentInstance", str(default_agent_instance_home("a", "windows", fake_home)))
        self.assertIn("LaunchAgents", str(default_service_dir("macos", fake_home)))
        self.assertIn("systemd", str(default_service_dir("linux", fake_home)))
        self.assertIn("tasks", str(default_service_dir("windows", fake_home)))
        self.assertIn("agent-pack", str(default_config_root("windows", fake_home)))
        self.assertIn("vigil", str(default_vigil_home("a", "linux", fake_home)))

    def test_macos_linux_and_windows_service_generators(self) -> None:
        for plat in ("macos", "linux", "windows"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg_root, svc_dir = self._seed_instance(root, "helper")
                res = apply_instance(
                    "helper",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override=plat,
                )
                self.assertEqual(res.slug, "helper")
                if plat == "macos":
                    plist_path = svc_dir / "io.constellation.agent-pack-sync.helper.plist"
                    self.assertTrue(plist_path.is_file())
                    data = plistlib.loads(plist_path.read_bytes())
                    self.assertEqual(data["StartInterval"], 1800)
                elif plat == "linux":
                    svc_file = svc_dir / "agent-pack-sync-helper.service"
                    tmr_file = svc_dir / "agent-pack-sync-helper.timer"
                    self.assertTrue(svc_file.is_file())
                    self.assertTrue(tmr_file.is_file())
                    self.assertIn("OnUnitActiveSec=1800s", tmr_file.read_text(encoding="utf-8"))
                    self.assertIn("UMask=0077", svc_file.read_text(encoding="utf-8"))
                elif plat == "windows":
                    cmd_file = svc_dir / "agent-pack-sync-helper.cmd"
                    self.assertTrue(cmd_file.is_file())
                    body = cmd_file.read_text(encoding="utf-8")
                    self.assertIn("@echo off", body)
                    self.assertIn("agent-pack", body)

    def test_url_deduplication_pinned_node_bin_and_team_pulse_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            cfg_root = root / "cfg"
            svc_dir = root / "services"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({
                    "revision": 1,
                    "config": {
                        "instructions": "",
                        "tool_connections": [
                            {"name": "ado-legacy-name", "url": "http://127.0.0.1:47911/mcp", "optional": True},
                            {"name": "user-other", "url": "http://127.0.0.1:9999/mcp", "optional": True},
                        ],
                    },
                }),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")

            custom_node = root / "custom-nvm" / "v22" / "bin" / "node"
            custom_node.parent.mkdir(parents=True)
            custom_node.write_text("#!/bin/sh\necho v26.15.1\n", encoding="utf-8")
            custom_node.chmod(0o755)

            inst_cfg = cfg_root / "helper"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                f'[instance]\nslug = "helper"\nname = "Helper"\n'
                f'agent_instance_home = "{ai_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "{custom_node}"\n\n'
                f'[integrations]\nworkiq = false\nreach_browser = true\nteam_pulse = true\nado = true\n\n'
                f'[integrations.ado_config]\nconnection_name = "ado-custom"\norg = "myorg"\n',
                encoding="utf-8",
            )

            res = apply_instance(
                "helper",
                config_root=cfg_root,
                service_dir=svc_dir,
                manage_services=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                platform_override="macos",
            )

            # 1. URL deduplication + custom connection_name: no duplicate port 47911 entry!
            cfg = json.loads((ai_home / "config.json").read_text(encoding="utf-8"))
            conns = [(c["name"], c["url"]) for c in cfg["config"]["tool_connections"]]
            self.assertEqual(
                conns,
                [
                    ("user-other", "http://127.0.0.1:9999/mcp"),
                    ("reach-browser", "http://127.0.0.1:7334/mcp"),
                    ("ado-custom", "http://127.0.0.1:47911/mcp"),
                ],
            )

            # 2. Pinned node_bin used + its parent dir prepended to PATH in ADO plist.
            ado_plist = plistlib.loads((svc_dir / "io.constellation.helper-ado-mcp-bridge.plist").read_bytes())
            self.assertIn(str(custom_node), ado_plist["ProgramArguments"])
            self.assertTrue(ado_plist["EnvironmentVariables"]["PATH"].startswith(f"{custom_node.parent}:"))
            self.assertEqual(ado_plist["ThrottleInterval"], 2)

            # 3. Missing team_pulse_config emits clear warning note.
            self.assertTrue(any("team_pulse_config" in n for n in res.notes))

    def test_persistent_daemon_restart_intervals_stay_short(self) -> None:
        from agent_pack.services import ServiceDef, to_launchd_plist, to_systemd_service

        svc = ServiceDef(
            name="agent-pack-helper-workiq",
            macos_label="io.constellation.helper-workiq-mcp-bridge",
            argv=["/usr/bin/env", "workiq-mcp-bridge"],
            workdir=Path("/tmp"),
            env={"PATH": "/usr/bin"},
            log_dir=Path("/tmp"),
            log_prefix="workiq",
        )
        self.assertEqual(to_launchd_plist(svc)["ThrottleInterval"], 2)
        self.assertIn("RestartSec=2", to_systemd_service(svc))


if __name__ == "__main__":
    unittest.main()
