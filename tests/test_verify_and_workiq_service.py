"""Tests for pre-flight `verify_instance` and managed `workiq-mcp-bridge` service generation."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import tempfile
import unittest

from agent_pack.apply import apply_instance
from agent_pack.verify import verify_instance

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
            # Vigil's workiq-bridge-auth secret synced with AgentInstance's secret
            self.assertEqual(
                (ai_home / "secrets" / "workiq-bridge-auth").read_text(encoding="utf-8"),
                (vigil_home / "secrets" / "workiq-bridge-auth").read_text(encoding="utf-8"),
            )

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

            report = verify_instance("nova", config_root=cfg_root, check_mcp=False, timeout_s=2.0)
            self.assertFalse(report.ok)
            by_name = {c.name: c for c in report.checks}
            self.assertTrue(by_name["config_files"].ok)
            self.assertFalse(by_name["vigil_daemon"].ok)
            self.assertIn("Install Vigil", by_name["vigil_daemon"].remedy)
            self.assertFalse(by_name["vigil_acp"].ok)


if __name__ == "__main__":
    unittest.main()
