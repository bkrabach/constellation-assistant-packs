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


if __name__ == "__main__":
    unittest.main()
