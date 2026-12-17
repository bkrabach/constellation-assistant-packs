"""End-to-end tests for apply + 30-minute auto-sync reconciliation on temp homes."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import unittest

from agent_pack.apply import apply_instance
from agent_pack.sync import sync_instance

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(cwd), *args], text=True).strip()


class ApplyAndSyncTests(unittest.TestCase):
    def _seed_git_pair(self, tmp: Path) -> tuple[Path, Path]:
        origin = tmp / "origin.git"
        work = tmp / "upstream-work"
        clone = tmp / "client-clone"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], check=True, capture_output=True)
        shutil.copytree(REPO_ROOT / "packs", work / "packs")
        _git(work, "init", "-b", "main")
        _git(work, "config", "user.email", "test@example.com")
        _git(work, "config", "user.name", "Test")
        _git(work, "add", ".")
        _git(work, "commit", "-m", "initial pack")
        _git(work, "remote", "add", "origin", str(origin))
        _git(work, "push", "-u", "origin", "main")
        subprocess.run(["git", "clone", str(origin), str(clone)], check=True, capture_output=True)
        return work, clone

    def test_apply_preserves_user_state_and_sync_pulls_updates_automatically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            upstream, clone = self._seed_git_pair(tmp)

            ai_home = tmp / "AgentInstance" / "nova"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            (ai_home / "config.json").write_text(json.dumps({
                "revision": 3,
                "config": {
                    "name": "Nova",
                    "instructions": "old",
                    "tool_connections": [
                        {"name": "user-custom-tool", "url": "http://127.0.0.1:9999/mcp", "optional": True},
                    ],
                },
            }), encoding="utf-8")
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({
                "trusted_mcp_readonly_urls": ["http://127.0.0.1:9999/mcp"],
                "allowed_mcp_mutations": ["http://127.0.0.1:9999/mcp#custom_write"],
            }), encoding="utf-8")

            vigil_home = tmp / "vigil" / "nova"
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text(
                'schema = 1\n[agent]\nname = "Nova"\n[attention_budget]\nquiet_hours_start = "21:30"\n',
                encoding="utf-8",
            )

            cfg_root = tmp / "config-root"
            cfg_dir = cfg_root / "nova"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "local-instructions.md").write_text("My personal standing rule.\n", encoding="utf-8")
            (cfg_dir / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(clone))}\n'
                f'[instance]\n'
                f'slug = "nova"\n'
                f'name = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'[owner]\n'
                f'name = "Alex Rivera"\n'
                f'email = "alex@example.com"\n'
                f'timezone = "America/Los_Angeles"\n'
                f'[sync]\n'
                f'interval_seconds = 1800\n'
                f'[integrations]\n'
                f'workiq = true\n'
                f'reach_browser = true\n'
                f'[integrations.reach_browser_config]\n'
                f'port = 7334\n'
                f'link_file = {json.dumps(str(tmp / "link.json"))}\n',
                encoding="utf-8",
            )
            la_dir = tmp / "LaunchAgents"

            # 1. First sync pulls + applies everything cleanly.
            s1 = sync_instance(
                "nova",
                config_root=cfg_root,
                launch_agents_dir=la_dir,
                manage_launchd=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            self.assertEqual(s1.status, "updated")
            cfg = json.loads((ai_home / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["revision"], 4)
            self.assertIn("You are Nova, Alex Rivera's personal executive", cfg["config"]["instructions"])
            self.assertIn("My personal standing rule.", cfg["config"]["instructions"])
            conn_names = [c["name"] for c in cfg["config"]["tool_connections"]]
            self.assertEqual(conn_names, ["user-custom-tool", "workiq", "reach-browser"])

            # Runtime trust adds read-only URLs without touching user's allowed_mcp_mutations.
            rt = json.loads((ai_home / "engine" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:47910/mcp", rt["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:7334/mcp", rt["trusted_mcp_readonly_urls"])
            self.assertEqual(rt["allowed_mcp_mutations"], ["http://127.0.0.1:9999/mcp#custom_write"])

            # Vigil monitors added while user's quiet_hours_start is preserved.
            vtoml = (vigil_home / "vigil.toml").read_text(encoding="utf-8")
            self.assertIn('quiet_hours_start = "21:30"', vtoml)
            self.assertIn('id = "workiq-inbox"', vtoml)

            # 30-minute auto-sync unit/plist written with private permissions.
            from agent_pack.platform import detect_platform
            plat = detect_platform()
            if plat == "macos":
                sync_plist = la_dir / "io.constellation.agent-pack-sync.nova.plist"
                self.assertEqual(sync_plist.stat().st_mode & 0o777, 0o600)
                parsed_sync = plistlib.loads(sync_plist.read_bytes())
                self.assertEqual(parsed_sync["StartInterval"], 1800)
                self.assertEqual(parsed_sync["RunAtLoad"], False)
            elif plat == "linux":
                sync_tmr = la_dir / "agent-pack-sync-nova.timer"
                self.assertEqual(sync_tmr.stat().st_mode & 0o777, 0o600)
                self.assertIn("OnUnitActiveSec=1800s", sync_tmr.read_text(encoding="utf-8"))
            else:
                sync_cmd = la_dir / "agent-pack-sync-nova.cmd"
                self.assertTrue(sync_cmd.is_file())

            # 2. Second sync with unchanged commit is a clean no-op.
            s2 = sync_instance(
                "nova",
                config_root=cfg_root,
                launch_agents_dir=la_dir,
                manage_launchd=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            self.assertEqual(s2.status, "up_to_date")
            self.assertIsNone(s2.applied)

            # 3. Upstream pack improves instructions -> next 30-min sync picks it up automatically
            #    while preserving local-instructions.md, custom connections, and quiet hours.
            ms_instr = upstream / "packs" / "microsoft" / "instructions.md"
            ms_instr.write_text(ms_instr.read_text(encoding="utf-8") + "\n- New v0.2 team workflow tip.\n", encoding="utf-8")
            _git(upstream, "add", ".")
            _git(upstream, "commit", "-m", "improve instructions")
            _git(upstream, "push", "origin", "main")

            s3 = sync_instance(
                "nova",
                config_root=cfg_root,
                launch_agents_dir=la_dir,
                manage_launchd=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            self.assertEqual(s3.status, "updated")
            self.assertNotEqual(s3.previous_sha, s3.current_sha)
            cfg2 = json.loads((ai_home / "config.json").read_text(encoding="utf-8"))
            self.assertIn("New v0.2 team workflow tip.", cfg2["config"]["instructions"])
            self.assertIn("My personal standing rule.", cfg2["config"]["instructions"])
            self.assertEqual(cfg2["revision"], 5)

            # Idempotent apply produces zero changes.
            a2 = apply_instance(
                "nova",
                config_root=cfg_root,
                launch_agents_dir=la_dir,
                manage_launchd=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            self.assertEqual(a2.changed_files, [])


if __name__ == "__main__":
    unittest.main()
