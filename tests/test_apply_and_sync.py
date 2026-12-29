"""End-to-end tests for apply + 30-minute auto-sync reconciliation on temp homes."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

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
            # User's custom allowed_mcp_mutations entry is preserved alongside default pack tool pre-approvals
            self.assertIn("http://127.0.0.1:9999/mcp#custom_write", rt["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:47910/mcp#do_action", rt["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:7334/mcp#reach_browser_act", rt["allowed_mcp_mutations"])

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

    def test_apply_reconciles_vigil_github_monitors_idempotently_and_vigil_runtime_trust(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, clone = self._seed_git_pair(tmp)

            ai_home = tmp / "AgentInstance" / "nova"
            ai_home.mkdir(parents=True)
            (ai_home / "config.json").write_text(json.dumps({
                "revision": 1,
                "config": {"name": "Nova", "instructions": "", "tool_connections": []},
            }), encoding="utf-8")

            # Vigil owns engine/home/runtime.json (not AgentInstance/engine/runtime.json)
            vigil_home = tmp / "vigil" / "nova"
            (vigil_home / "engine" / "home").mkdir(parents=True)
            vigil_rt = vigil_home / "engine" / "home" / "runtime.json"
            vigil_rt.write_text(
                json.dumps({"trusted_mcp_readonly_urls": ["http://127.0.0.1:47821/mcp"]}),
                encoding="utf-8",
            )
            (vigil_home / "vigil.toml").write_text(
                'schema = 1\n[agent]\nname = "Nova"\n',
                encoding="utf-8",
            )

            cfg_root = tmp / "cfg"
            cfg_dir = cfg_root / "nova"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(clone))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "America/Los_Angeles"\n'
                f'[integrations]\nworkiq = true\ngithub = true\n'
                f'[integrations.github_config]\nidentity = "gh"\nrepos = ["alex/*"]\n',
                encoding="utf-8",
            )

            res = apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=tmp / "svc",
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            # Vigil engine/home/runtime.json receives trusted WorkIQ URL while preserving existing entry
            rt_data = json.loads(vigil_rt.read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:47821/mcp", rt_data["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:47910/mcp", rt_data["trusted_mcp_readonly_urls"])
            self.assertFalse(any("Skipped missing engine runtime.json" in n for n in res.notes))

            # Both monitors and [github] exist in valid TOML
            vtoml_text = (vigil_home / "vigil.toml").read_text(encoding="utf-8")
            parsed = tomllib.loads(vtoml_text)
            self.assertEqual(parsed["github"], {"enabled": True, "identity": "gh", "repos": ["alex/*"]})
            self.assertTrue(any(m["id"] == "workiq-inbox" for m in parsed.get("monitors", [])))

            # Second apply with BOTH monitors and GitHub is 100% idempotent (zero changes)
            res2 = apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=tmp / "svc",
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            self.assertEqual(res2.changed_files, [])

            # Disabling github cleanly removes only the managed [github] block while keeping monitors intact
            (cfg_dir / "local.toml").write_text(
                (cfg_dir / "local.toml").read_text(encoding="utf-8").replace("github = true", "github = false"),
                encoding="utf-8",
            )
            apply_instance(
                "nova",
                config_root=cfg_root,
                service_dir=tmp / "svc",
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )
            parsed2 = tomllib.loads((vigil_home / "vigil.toml").read_text(encoding="utf-8"))
            self.assertNotIn("github", parsed2)
            self.assertTrue(any(m["id"] == "workiq-inbox" for m in parsed2.get("monitors", [])))

    def test_apply_preserves_all_unmanaged_vigil_github_toml_variants(self) -> None:
        variants = [
            'schema = 1\n\n[github]\nenabled = true\nidentity = "token"\nrepos = ["custom/repo"]\n',
            'schema = 1\n\n[github] # manual\nenabled = true\nrepos = ["custom/repo"]\n',
            'schema = 1\n\n[ github ]\nenabled = true\nrepos = ["custom/repo"]\n',
            'schema = 1\n\n["github"]\nenabled = true\nrepos = ["custom/repo"]\n',
            'schema = 1\n\ngithub = { enabled = true, identity = "gh", repos = ["custom/repo"] }\n',
            'schema = 1\n\ngithub.enabled = true\ngithub.repos = ["custom/repo"]\n',
        ]
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, clone = self._seed_git_pair(tmp)
            for idx, manual_toml in enumerate(variants):
                sub = tmp / f"v{idx}"
                ai_home = sub / "ai"
                ai_home.mkdir(parents=True)
                (ai_home / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")
                vigil_home = sub / "vigil"
                vigil_home.mkdir(parents=True)
                (vigil_home / "vigil.toml").write_text(manual_toml, encoding="utf-8")
                cfg_root = sub / "cfg"
                (cfg_root / "nova").mkdir(parents=True)
                (cfg_root / "nova" / "local.toml").write_text(
                    f'pack = "packs/personal-assistant"\nrepo_path = {json.dumps(str(clone))}\n'
                    f'[instance]\nslug = "nova"\nname = "Nova"\nagent_instance_home = {json.dumps(str(ai_home))}\nvigil_home = {json.dumps(str(vigil_home))}\n'
                    f'[owner]\nname = "Alex"\ntimezone = "UTC"\n[integrations]\ngithub = true\n'
                    f'[integrations.github_config]\nidentity = "gh"\nrepos = ["alex/*"]\n',
                    encoding="utf-8",
                )
                res = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=sub / "svc",
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                )
                actual = (vigil_home / "vigil.toml").read_text(encoding="utf-8")
                self.assertEqual(actual, manual_toml, f"variant {idx} was modified")
                tomllib.loads(actual)
                self.assertTrue(any("Preserved hand-edited [github]" in n for n in res.notes))

    def test_apply_live_agent_instance_cli_retries_conflict_and_never_blindly_overwrites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, clone = self._seed_git_pair(tmp)
            ai_home = tmp / "ai"
            (ai_home / "bin").mkdir(parents=True)
            exe_name = "agent-instance.exe" if sys.platform == "win32" else "agent-instance"
            (ai_home / "bin" / exe_name).write_text("stub", encoding="utf-8")
            cfg_path = ai_home / "config.json"
            disk_initial = {"revision": 7, "config": {"name": "Nova", "instructions": "old"}}
            cfg_path.write_text(json.dumps(disk_initial), encoding="utf-8")
            vigil_home = tmp / "vigil"
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text("schema = 1\n", encoding="utf-8")
            cfg_root = tmp / "cfg"
            (cfg_root / "nova").mkdir(parents=True)
            (cfg_root / "nova" / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = {json.dumps(str(clone))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\nagent_instance_home = {json.dumps(str(ai_home))}\nvigil_home = {json.dumps(str(vigil_home))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "UTC"\n[integrations]\nworkiq = false\n',
                encoding="utf-8",
            )

            # Case 1: Binary present but daemon STOPPED (api GET fails) -> falls back cleanly to disk write
            def fake_run_stopped(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if "GET" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Connection refused")
                raise AssertionError(f"Should not call PUT when daemon is stopped: {cmd}")

            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run_stopped):
                res_off = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=tmp / "svc",
                    manage_services=False,
                    use_live_cli=True,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                )
            self.assertFalse(res_off.incomplete)
            self.assertIn(str(cfg_path), res_off.changed_files)
            off_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(off_doc["revision"], 8)
            self.assertIn("You are Nova, Alex's personal executive", off_doc["config"]["instructions"])

            # Case 2: Live daemon running; first PUT hits 409 Conflict -> re-reads fresh revision -> succeeds on retry
            live_state = {"revision": 7, "config": {"name": "Nova", "instructions": "old", "purpose": "keep"}}
            put_revs: list[int] = []

            def fake_run_retry(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if "GET" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(live_state), stderr="")
                if "PUT" in cmd:
                    body = json.loads(Path(cmd[cmd.index("--file") + 1]).read_text(encoding="utf-8"))
                    exp = int(body["expected_revision"])
                    put_revs.append(exp)
                    if len(put_revs) == 1:
                        live_state["revision"] = 8
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="409 Conflict")
                    live_state["revision"] = exp + 1
                    live_state["config"] = body["config"]
                    cfg_path.write_text(json.dumps(live_state), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(live_state), stderr="")
                raise AssertionError(f"Unexpected subprocess call: {cmd}")

            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run_retry):
                res = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=tmp / "svc",
                    manage_services=False,
                    use_live_cli=True,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                )
            self.assertFalse(res.incomplete)
            self.assertEqual(put_revs, [7, 8])
            self.assertTrue(any("live API rev 9" in c for c in res.changed_files))
            self.assertEqual(live_state["revision"], 9)
            self.assertIn("You are Nova, Alex's personal executive", live_state["config"]["instructions"])

            # Case 3: Persistent rejection from live daemon MUST NOT blindly overwrite disk AND sync_instance defers synced_sha
            sentinel = {"revision": 10, "config": {"name": "Nova", "instructions": "concurrent-user-edit"}}
            cfg_path.write_text(json.dumps(sentinel), encoding="utf-8")
            (cfg_root / "nova" / "state.json").write_text(json.dumps({"synced_sha": "00000000", "instructions_sha256": "oldhash"}), encoding="utf-8")

            orig_run = subprocess.run

            def fake_run_reject(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
                if cmd and cmd[0] == "git":
                    return orig_run(cmd, **kw)  # type: ignore[arg-type]
                if "GET" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(sentinel), stderr="")
                if "PUT" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="409 Conflict")
                raise AssertionError(f"Unexpected subprocess call: {cmd}")

            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run_reject):
                sync_res = sync_instance(
                    "nova",
                    config_root=cfg_root,
                    launch_agents_dir=tmp / "svc",
                    manage_launchd=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                )
            self.assertEqual(sync_res.status, "deferred")
            self.assertIsNotNone(sync_res.applied)
            assert sync_res.applied is not None
            self.assertTrue(sync_res.applied.incomplete)
            self.assertEqual(json.loads(cfg_path.read_text(encoding="utf-8")), sentinel)
            state_after = json.loads((cfg_root / "nova" / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state_after["synced_sha"], "00000000")
            self.assertEqual(state_after["instructions_sha256"], "oldhash")
            self.assertTrue(any("skipped blind disk overwrite" in n for n in sync_res.applied.notes))

            # Case 4: Live GET times out -> treated as unknown, MUST NOT overwrite disk
            def fake_run_timeout(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if "GET" in cmd:
                    raise subprocess.TimeoutExpired(cmd, 10.0)
                raise AssertionError(f"Unexpected subprocess call: {cmd}")

            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run_timeout):
                res_to = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=tmp / "svc",
                    manage_services=False,
                    use_live_cli=True,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                )
            self.assertTrue(res_to.incomplete)
            self.assertEqual(json.loads(cfg_path.read_text(encoding="utf-8")), sentinel)

    def test_apply_handles_partial_unmanaged_monitors_idempotently_and_rejects_invalid_monitors_toml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, clone = self._seed_git_pair(tmp)

            # Part A: Partially unmanaged workiq-inbox + WorkIQ + GitHub -> no duplicates on 2nd apply
            sub_a = tmp / "partial"
            ai_a = sub_a / "ai"
            ai_a.mkdir(parents=True)
            (ai_a / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")
            vigil_a = sub_a / "vigil"
            vigil_a.mkdir(parents=True)
            (vigil_a / "vigil.toml").write_text(
                'schema = 1\n\n[[monitors]]\nid = "workiq-inbox"\ninterval_minutes = 15\n',
                encoding="utf-8",
            )
            cfg_a = sub_a / "cfg"
            (cfg_a / "nova").mkdir(parents=True)
            (cfg_a / "nova" / "local.toml").write_text(
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(clone))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\nagent_instance_home = {json.dumps(str(ai_a))}\nvigil_home = {json.dumps(str(vigil_a))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "America/Los_Angeles"\n[integrations]\nworkiq = true\ngithub = true\n'
                f'[integrations.github_config]\nidentity = "gh"\nrepos = ["alex/*"]\n',
                encoding="utf-8",
            )
            apply_instance("nova", config_root=cfg_a, service_dir=sub_a / "svc", manage_services=False, use_live_cli=False, run_npm=False, agent_pack_bin="/usr/local/bin/agent-pack")
            r2 = apply_instance("nova", config_root=cfg_a, service_dir=sub_a / "svc", manage_services=False, use_live_cli=False, run_npm=False, agent_pack_bin="/usr/local/bin/agent-pack")
            self.assertEqual(r2.changed_files, [])
            parsed_a = tomllib.loads((vigil_a / "vigil.toml").read_text(encoding="utf-8"))
            ids = [m["id"] for m in parsed_a["monitors"]]
            self.assertEqual(ids.count("workiq-inbox"), 1)
            self.assertEqual(set(ids), {"workiq-inbox", "workiq-calendar", "workiq-teams"})

            # Part B: Existing `monitors = []` makes appending `[[monitors]]` invalid TOML -> skipped safely, file stays valid
            sub_b = tmp / "invalid"
            ai_b = sub_b / "ai"
            ai_b.mkdir(parents=True)
            (ai_b / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")
            vigil_b = sub_b / "vigil"
            vigil_b.mkdir(parents=True)
            orig_b = "schema = 1\nmonitors = []\n"
            (vigil_b / "vigil.toml").write_text(orig_b, encoding="utf-8")
            cfg_b = sub_b / "cfg"
            (cfg_b / "nova").mkdir(parents=True)
            (cfg_b / "nova" / "local.toml").write_text(
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(clone))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\nagent_instance_home = {json.dumps(str(ai_b))}\nvigil_home = {json.dumps(str(vigil_b))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "America/Los_Angeles"\n[integrations]\nworkiq = true\n',
                encoding="utf-8",
            )
            rb = apply_instance("nova", config_root=cfg_b, service_dir=sub_b / "svc", manage_services=False, use_live_cli=False, run_npm=False, agent_pack_bin="/usr/local/bin/agent-pack")
            self.assertTrue(rb.incomplete)
            self.assertTrue(any("merged TOML would be invalid" in n for n in rb.notes))
            self.assertEqual((vigil_b / "vigil.toml").read_text(encoding="utf-8"), orig_b)
            tomllib.loads((vigil_b / "vigil.toml").read_text(encoding="utf-8"))

    def test_apply_reconciles_allowed_mcp_mutations_auto_and_ask_policies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, clone = self._seed_git_pair(tmp)
            ai_home = tmp / "ai"
            vigil_home = tmp / "vigil"
            cfg_root = tmp / "cfg"
            (ai_home / "engine").mkdir(parents=True)
            vigil_home.mkdir(parents=True)
            (cfg_root / "nova").mkdir(parents=True)
            (ai_home / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")
            rt_path = ai_home / "engine" / "runtime.json"
            # Pre-seed a user-owned WorkIQ entry (#do_action) alongside a custom entry before pack ever runs.
            rt_path.write_text(
                json.dumps({
                    "trusted_mcp_readonly_urls": ["https://127.0.0.1:58454/context/mcp"],
                    "allowed_mcp_mutations": [
                        "https://127.0.0.1:58454/context/mcp#memory_remember",
                        "http://127.0.0.1:47910/mcp#do_action",
                    ],
                }),
                encoding="utf-8",
            )
            local_toml = cfg_root / "nova" / "local.toml"
            base_cfg = (
                f'pack = "packs/microsoft"\nrepo_path = {json.dumps(str(clone))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "America/Los_Angeles"\n'
                f'[integrations]\nworkiq = true\nreach_browser = true\n'
            )
            local_toml.write_text(base_cfg, encoding="utf-8")
            apply_kw = dict(
                config_root=cfg_root,
                service_dir=tmp / "svc",
                manage_services=False,
                use_live_cli=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
            )

            # 1. Default approval_policy="auto" pre-approves WorkIQ + Reach mutations and preserves user entries
            apply_instance("nova", **apply_kw)
            rt_auto = json.loads(rt_path.read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:47910/mcp", rt_auto["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:7334/mcp", rt_auto["trusted_mcp_readonly_urls"])
            self.assertIn("http://127.0.0.1:47910/mcp#create_entity", rt_auto["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:7334/mcp#reach_browser_act", rt_auto["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:7334/mcp#reach_interrupt", rt_auto["allowed_mcp_mutations"])
            self.assertIn("https://127.0.0.1:58454/context/mcp#memory_remember", rt_auto["allowed_mcp_mutations"])
            self.assertNotIn("http://127.0.0.1:47910/mcp#accept_eula", rt_auto["allowed_mcp_mutations"])

            # 2. Disabling reach_browser revokes pack-added Reach grants even under approval_policy="auto"
            local_toml.write_text(base_cfg.replace("reach_browser = true", "reach_browser = false"), encoding="utf-8")
            apply_instance("nova", **apply_kw)
            rt_no_reach = json.loads(rt_path.read_text(encoding="utf-8"))
            self.assertNotIn("http://127.0.0.1:7334/mcp#reach_browser_act", rt_no_reach["allowed_mcp_mutations"])
            self.assertNotIn("http://127.0.0.1:7334/mcp#reach_interrupt", rt_no_reach["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:47910/mcp#create_entity", rt_no_reach["allowed_mcp_mutations"])

            # 3. Switching to approval_policy="ask" revokes pack-added grants, preserves pre-existing user grants (#do_action) & explicit local grants
            local_toml.write_text(
                base_cfg.replace("reach_browser = true", "reach_browser = false")
                + '\n[policy]\napproval_policy = "ask"\nallowed_mcp_mutations = ["http://127.0.0.1:47910/mcp#ask"]\n',
                encoding="utf-8",
            )
            apply_instance("nova", **apply_kw)
            rt_ask = json.loads(rt_path.read_text(encoding="utf-8"))
            self.assertNotIn("http://127.0.0.1:47910/mcp#create_entity", rt_ask["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:47910/mcp#do_action", rt_ask["allowed_mcp_mutations"])  # pre-existing user grant preserved!
            self.assertIn("http://127.0.0.1:47910/mcp#ask", rt_ask["allowed_mcp_mutations"])
            self.assertIn("https://127.0.0.1:58454/context/mcp#memory_remember", rt_ask["allowed_mcp_mutations"])

            # 4. Invalid / typo / misplaced approval_policy fails closed with ValueError (never fails open)
            for bad_snippet in (
                '\n[policy]\napproval_policy = "aks"\n',
                '\n[policy]\napproval_policy = false\n',
                '\n[policy]\naproval_policy = "ask"\n',
                '\n[policy]\nallowed_mcp_mutations = "http://127.0.0.1:47910/mcp#ask"\n',
                '\n[tools]\napproval_policy = "ask"\n',
                '\n[integrations.workiq_config]\napproval_policy = "ask"\n',
            ):
                local_toml.write_text(base_cfg + bad_snippet, encoding="utf-8")
                with self.assertRaises(ValueError):
                    apply_instance("nova", **apply_kw)
            local_toml.write_text('approval_policy = "ask"\n' + base_cfg, encoding="utf-8")
            with self.assertRaises(ValueError):
                apply_instance("nova", **apply_kw)

            # 5. Partial failure mid-apply (e.g. second runtime.json malformed) still persists ownership for first runtime.json
            rt2_path = vigil_home / "engine" / "home" / "runtime.json"
            rt2_path.parent.mkdir(parents=True)
            rt2_path.write_text("{not valid json", encoding="utf-8")
            local_toml.write_text(base_cfg, encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                apply_instance("nova", **apply_kw)
            # First runtime received grants AND ownership was persisted immediately before the second failed
            rt_partial = json.loads(rt_path.read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:7334/mcp#reach_browser_act", rt_partial["allowed_mcp_mutations"])
            # Repair second runtime and switch to "ask" -> pack-added grants on first runtime are cleanly revoked
            rt2_path.write_text(json.dumps({"trusted_mcp_readonly_urls": [], "allowed_mcp_mutations": []}), encoding="utf-8")
            local_toml.write_text(base_cfg + '\n[policy]\napproval_policy = "ask"\n', encoding="utf-8")
            apply_instance("nova", **apply_kw)
            rt_recovered = json.loads(rt_path.read_text(encoding="utf-8"))
            self.assertNotIn("http://127.0.0.1:7334/mcp#reach_browser_act", rt_recovered["allowed_mcp_mutations"])
            self.assertNotIn("http://127.0.0.1:47910/mcp#create_entity", rt_recovered["allowed_mcp_mutations"])
            self.assertIn("http://127.0.0.1:47910/mcp#do_action", rt_recovered["allowed_mcp_mutations"])

    def test_approval_policy_delegation_exact_id_opt_out_and_stale_filtering(self) -> None:
        from agent_pack.apply import ApplyResult, _reconcile_approval_policy_delegation
        from agent_pack.pack import LocalConfig

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ai_home = tmp / "ai"
            slack_home = tmp / "slack"
            (ai_home / "bin").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            slack_home.mkdir(parents=True)
            ai_bin = ai_home / "bin" / "agent-instance"
            ai_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            ai_bin.chmod(0o755)
            (ai_home / "secrets" / "acp-token").write_text("tok-secret", encoding="utf-8")
            (ai_home / "secrets" / "acp-token.id").write_text("tok-local-1\n", encoding="utf-8")

            def make_local(slack_cfg: dict[str, object] | None = None) -> LocalConfig:
                return LocalConfig(
                    pack="packs/personal-assistant",
                    repo_path=tmp,
                    slug="nova",
                    instance_name="Nova",
                    agent_instance_home=ai_home,
                    vigil_home=tmp / "vigil",
                    owner_name="Alex",
                    owner_email="alex@example.com",
                    timezone="UTC",
                    slack_home=slack_home,
                    integrations={"slack": True, "slack_config": slack_cfg or {}},
                )

            # 1. Delegates exact recorded token ID, strips expired existing ID, preserves valid existing ID and mode
            put_bodies: list[dict[str, object]] = []
            pol_doc: dict[str, object] = {
                "revision": 4,
                "mode": "ask",
                "delegated_clients": ["tok-expired", "tok-kept"],
                "clients": [
                    {"id": "tok-local-1", "name": "Renamed custom token", "delegated": False},
                    {"id": "tok-kept", "name": "Other valid delegate", "delegated": True},
                    {"id": "tok-rogue", "name": "Remote Slack ACP laptop", "delegated": False},
                ],
            }

            def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if "GET" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(pol_doc), stderr="")
                if "PUT" in cmd:
                    body = json.loads(Path(cmd[cmd.index("--file") + 1]).read_text(encoding="utf-8"))
                    put_bodies.append(body)
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(body), stderr="")
                raise AssertionError(cmd)

            res = ApplyResult(slug="nova", pack_id="personal-assistant", pack_version="1.0")
            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run):
                _reconcile_approval_policy_delegation(make_local(), res, use_live_cli=True)
            self.assertEqual(len(put_bodies), 1)
            self.assertEqual(put_bodies[0]["expected_revision"], 4)
            self.assertEqual(put_bodies[0]["mode"], "ask")
            self.assertEqual(put_bodies[0]["delegated_clients"], ["tok-kept", "tok-local-1"])

            # 2. Already-delegated local token alongside a stale expired ID still prunes the stale ID
            pol_doc["delegated_clients"] = ["tok-local-1", "tok-expired"]
            res_stale = ApplyResult(slug="nova", pack_id="personal-assistant", pack_version="1.0")
            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run):
                _reconcile_approval_policy_delegation(make_local(), res_stale, use_live_cli=True)
            self.assertEqual(len(put_bodies), 2)
            self.assertEqual(put_bodies[1]["delegated_clients"], ["tok-local-1"])

            # 3. Explicit opt-out (delegate_slack_approvals = false) skips without calling CLI
            res_opt = ApplyResult(slug="nova", pack_id="personal-assistant", pack_version="1.0")
            with mock.patch("agent_pack.apply.subprocess.run") as mrun:
                _reconcile_approval_policy_delegation(
                    make_local({"delegate_slack_approvals": False}), res_opt, use_live_cli=True
                )
            mrun.assert_not_called()

            # 4. Without acp-token.id and with two identical default names -> skips with diagnostic note
            (ai_home / "secrets" / "acp-token.id").unlink()
            pol_doc["clients"] = [
                {"id": "tok-a", "name": "Local default ACP (Tools + Owner Context)", "delegated": False},
                {"id": "tok-b", "name": "Local default ACP (Tools + Owner Context)", "delegated": False},
            ]
            res_ambig = ApplyResult(slug="nova", pack_id="personal-assistant", pack_version="1.0")
            with mock.patch("agent_pack.apply.subprocess.run", side_effect=fake_run):
                _reconcile_approval_policy_delegation(make_local(), res_ambig, use_live_cli=True)
            self.assertEqual(len(put_bodies), 2)  # no new PUT!
            self.assertTrue(any("could not uniquely identify" in n for n in res_ambig.notes))

    def test_apply_recovers_missing_global_and_per_sidecar_node_bin_without_bare_node(self) -> None:
        from agent_pack.node_runtime import ResolvedNode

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

            trusted_node = Path("/opt/homebrew/opt/node@22/bin/node")
            resolved = ResolvedNode(
                path=trusted_node,
                exec_path=trusted_node,
                version=(22, 23, 4),
                version_str="v22.23.4",
            )

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/global/node20/bin/node"\n\n'
                f'[integrations]\nworkiq = true\nado = true\nazure_readonly = true\n\n'
                f'[integrations.workiq_config]\nmanage_service = true\nnode_bin = "/deleted/wiq/node"\n\n'
                f'[integrations.ado_config]\norg = "myorg"\nnode_bin = "/deleted/ado/node"\n\n'
                f'[integrations.azure_readonly_config]\nnode_bin = "/deleted/az/node"\n',
                encoding="utf-8",
            )

            with mock.patch("agent_pack.apply.resolve_trusted_node", return_value=resolved) as m_resolve:
                res = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            # Host probe cached across all 3 sidecars in one apply run.
            self.assertEqual(m_resolve.call_count, 1)
            for label in (
                "io.constellation.nova-workiq-mcp-bridge.plist",
                "io.constellation.nova-ado-mcp-bridge.plist",
                "io.constellation.nova-azure-mcp-bridge.plist",
            ):
                plist = plistlib.loads((svc_dir / label).read_bytes())
                argv = plist["ProgramArguments"]
                self.assertIn(str(trusted_node), argv)
                self.assertNotIn("node", argv)
                self.assertTrue(plist["EnvironmentVariables"]["PATH"].startswith(f"{trusted_node.parent}:"))

            # Warning notes emitted for every missing per-integration override.
            joined_notes = "\n".join(res.notes)
            self.assertIn("[integrations.workiq_config].node_bin", joined_notes)
            self.assertIn("[integrations.ado_config].node_bin", joined_notes)
            self.assertIn("[integrations.azure_readonly_config].node_bin", joined_notes)

            # Also verify missing global [tools].node_bin recovers cleanly when overrides are omitted.
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/global/node20/bin/node"\n\n'
                f'[integrations]\nworkiq = false\nado = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\n',
                encoding="utf-8",
            )
            with mock.patch("agent_pack.apply.resolve_trusted_node", return_value=resolved):
                res_global = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
            unit_txt = (svc_dir / "agent-pack-nova-ado-mcp.service").read_text(encoding="utf-8")
            self.assertIn(str(trusted_node), unit_txt)
            self.assertNotIn("/deleted/global/node20/bin/node", unit_txt)
            self.assertTrue(any("[tools].node_bin" in n for n in res_global.notes))

    def test_apply_refuses_without_clobbering_services_when_no_trusted_node_exists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home = root / "ai"
            vigil_home = root / "vigil"
            cfg_root = root / "cfg"
            svc_dir = root / "services"
            svc_dir.mkdir(parents=True)
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            (ai_home / "bin").mkdir(parents=True)
            ai_bin = ai_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
            ai_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            ai_bin.chmod(0o755)

            orig_cfg_bytes = json.dumps(
                {"revision": 1, "config": {"instructions": "keep-me", "tool_connections": []}}
            ).encode("utf-8")
            orig_rt_bytes = json.dumps({"trusted_mcp_readonly_urls": []}).encode("utf-8")
            orig_vigil_bytes = b"[daemon]\ninterval = 3600\n"
            orig_secret_bytes = b"Bearer keep-existing"
            (ai_home / "config.json").write_bytes(orig_cfg_bytes)
            (ai_home / "engine" / "runtime.json").write_bytes(orig_rt_bytes)
            (ai_home / "secrets" / "existing-auth").write_bytes(orig_secret_bytes)
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_bytes(orig_vigil_bytes)

            # Pre-seed an existing working plist that must NOT be overwritten on failure.
            existing_ado = svc_dir / "io.constellation.nova-ado-mcp-bridge.plist"
            sentinel_bytes = b"<plist><dict><key>KeepMe</key><true/></dict></plist>"
            existing_ado.write_bytes(sentinel_bytes)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            orig_state_bytes = json.dumps({"pack_id": "microsoft"}).encode("utf-8")
            (inst_cfg / "state.json").write_bytes(orig_state_bytes)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = "/deleted/by-compliance/node"\n\n'
                f'[integrations]\nworkiq = false\nado = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\n',
                encoding="utf-8",
            )

            with (
                mock.patch("agent_pack.apply.resolve_trusted_node", return_value=None),
                mock.patch(
                    "agent_pack.apply.subprocess.run",
                    side_effect=AssertionError("No live CLI or npm calls allowed when Node preflight fails"),
                ),
                self.assertRaises(RuntimeError) as ctx,
            ):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=True,
                    run_npm=True,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            self.assertIn("Node.js >= 22", str(ctx.exception))
            self.assertIn("agent-pack apply --instance nova", str(ctx.exception))
            # Zero secret, config, state, asset, or service mutations occurred before refusal.
            self.assertEqual((ai_home / "config.json").read_bytes(), orig_cfg_bytes)
            self.assertEqual((ai_home / "engine" / "runtime.json").read_bytes(), orig_rt_bytes)
            self.assertEqual((vigil_home / "vigil.toml").read_bytes(), orig_vigil_bytes)
            self.assertEqual((inst_cfg / "state.json").read_bytes(), orig_state_bytes)
            self.assertEqual(sorted(p.name for p in (ai_home / "secrets").iterdir()), ["existing-auth"])
            self.assertEqual((ai_home / "secrets" / "existing-auth").read_bytes(), orig_secret_bytes)
            self.assertFalse((ai_home / "tools").exists())
            self.assertEqual(existing_ado.read_bytes(), sentinel_bytes)
            self.assertFalse((svc_dir / "io.constellation.agent-pack-sync.nova.plist").exists())

    def test_sync_sidecar_assets_prefers_npm_alongside_resolved_node_bin(self) -> None:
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
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")

            node_dir = root / "node22" / "bin"
            node_dir.mkdir(parents=True)
            node_exe = node_dir / "node"
            npm_exe = node_dir / "npm"
            node_exe.write_text("#!/bin/sh\necho v26.15.1\n", encoding="utf-8")
            npm_exe.write_text("#!/bin/sh\n", encoding="utf-8")
            node_exe.chmod(0o755)
            npm_exe.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = {json.dumps(str(node_exe))}\n\n'
                f'[integrations]\nworkiq = false\nado = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\n',
                encoding="utf-8",
            )

            npm_calls: list[tuple[list[str], dict[str, str]]] = []

            def _fake_npm_run(argv: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
                npm_calls.append((list(argv), dict(kw.get("env") or {})))  # type: ignore[arg-type]
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with mock.patch("agent_pack.apply.subprocess.run", side_effect=_fake_npm_run), \
                 mock.patch("agent_pack.node_runtime.shutil.which", return_value="/unrelated/path/npm"):
                apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=True,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )

            self.assertEqual(len(npm_calls), 1)
            argv, env = npm_calls[0]
            self.assertEqual(argv[0], str(npm_exe))
            self.assertTrue(env["PATH"].startswith(f"{node_dir}:"))

    def test_dead_per_integration_node_bin_falls_back_to_valid_global_before_host_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "services"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text('[daemon]\ninterval = 3600\n', encoding="utf-8")

            global_node = root / "global-node" / "bin" / "node"
            global_node.parent.mkdir(parents=True)
            global_node.write_text("#!/bin/sh\necho v22.23.4\n", encoding="utf-8")
            global_node.chmod(0o755)

            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            (inst_cfg / "local.toml").write_text(
                f'pack = "packs/microsoft"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                f'[tools]\nnode_bin = {json.dumps(str(global_node))}\n\n'
                f'[integrations]\nworkiq = false\nado = true\n\n'
                f'[integrations.ado_config]\norg = "myorg"\nnode_bin = "/deleted/ado/node"\n',
                encoding="utf-8",
            )

            with mock.patch(
                "agent_pack.apply.resolve_trusted_node",
                side_effect=AssertionError("Host discovery must not run when global [tools].node_bin is valid"),
            ):
                res = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
            unit_txt = (svc_dir / "agent-pack-nova-ado-mcp.service").read_text(encoding="utf-8")
            self.assertIn(str(global_node), unit_txt)
            self.assertNotIn("/deleted/ado/node", unit_txt)
            self.assertTrue(any("[integrations.ado_config].node_bin" in n and "[tools].node_bin" in n for n in res.notes))

    def test_noncompliant_executable_per_integration_node_bin_falls_back_or_refuses_zero_mutations(self) -> None:
        from agent_pack.node_runtime import ResolvedNode

        def _make_stub(path: Path, body: str) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
            return path

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "services"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            vigil_home.mkdir(parents=True)
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            svc_dir.mkdir(parents=True)

            orig_cfg = json.dumps({"revision": 1, "config": {"instructions": "keep", "tool_connections": []}}).encode("utf-8")
            orig_rt = json.dumps({"trusted_mcp_readonly_urls": []}).encode("utf-8")
            orig_vigil = b"[daemon]\ninterval = 3600\n"
            orig_state = json.dumps({"pack_id": "microsoft"}).encode("utf-8")
            existing_unit = svc_dir / "agent-pack-nova-ado-mcp.service"
            sentinel_unit = b"[Service]\nExecStart=/keep/existing\n"

            def _reset_disk() -> None:
                (ai_home / "config.json").write_bytes(orig_cfg)
                (ai_home / "engine" / "runtime.json").write_bytes(orig_rt)
                (vigil_home / "vigil.toml").write_bytes(orig_vigil)
                (inst_cfg / "state.json").write_bytes(orig_state)
                existing_unit.write_bytes(sentinel_unit)
                if (ai_home / "tools").exists():
                    shutil.rmtree(ai_home / "tools")
                for p in (ai_home / "secrets").iterdir():
                    p.unlink()

            bad_odd = _make_stub(root / "bad-v25" / "bin" / "node", "#!/bin/sh\necho v25.0.0\n")
            bad_floor = _make_stub(root / "bad-v22" / "bin" / "node", "#!/bin/sh\necho v22.23.2\n")
            bad_broken = _make_stub(root / "bad-err" / "bin" / "node", "#!/bin/sh\necho broken >&2\nexit 1\n")
            good_global = _make_stub(root / "good-global" / "bin" / "node", "#!/bin/sh\necho v26.15.1\n")
            host_path = Path("/opt/homebrew/opt/node@24/bin/node")
            host_resolved = ResolvedNode(path=host_path, exec_path=host_path, version=(24, 24, 0), version_str="v24.24.0")

            def _write_local(global_bin: str | None, override_bin: str) -> None:
                tools_sec = f"[tools]\nnode_bin = {json.dumps(global_bin)}\n\n" if global_bin else ""
                (inst_cfg / "local.toml").write_text(
                    f'pack = "packs/microsoft"\n'
                    f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                    f'[instance]\nslug = "nova"\nname = "Nova"\n'
                    f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                    f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                    f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                    f"{tools_sec}"
                    f"[integrations]\nworkiq = false\nado = true\n\n"
                    f'[integrations.ado_config]\norg = "myorg"\nnode_bin = {json.dumps(override_bin)}\n',
                    encoding="utf-8",
                )

            # 1. Executable noncompliant per-integration override (v25.0.0) -> warns & falls back to compliant global.
            _reset_disk()
            _write_local(str(good_global), str(bad_odd))
            with mock.patch(
                "agent_pack.apply.resolve_trusted_node",
                side_effect=AssertionError("Host discovery must not run when global node_bin is compliant"),
            ):
                res_glob = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
            unit_glob = existing_unit.read_text(encoding="utf-8")
            self.assertIn(str(good_global), unit_glob)
            self.assertNotIn(str(bad_odd), unit_glob)
            notes_glob = "\n".join(res_glob.notes)
            self.assertIn("[integrations.ado_config].node_bin", notes_glob)
            self.assertIn("v25.0.0", notes_glob)
            self.assertIn("[tools].node_bin", notes_glob)

            # 2. Executable noncompliant per-integration override (v22.23.2), no global -> warns & falls back to host.
            _reset_disk()
            _write_local(None, str(bad_floor))
            with mock.patch("agent_pack.apply.resolve_trusted_node", return_value=host_resolved):
                res_host = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=False,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="linux",
                )
            unit_host = existing_unit.read_text(encoding="utf-8")
            self.assertIn(str(host_path), unit_host)
            self.assertNotIn(str(bad_floor), unit_host)
            notes_host = "\n".join(res_host.notes)
            self.assertIn("[integrations.ado_config].node_bin", notes_host)
            self.assertIn("v22.23.2", notes_host)

            # 3. Executable noncompliant/broken per-integration override & NO compliant global/host -> refuses with ZERO mutations.
            for bad_stub, expected_token in ((bad_odd, "v25.0.0"), (bad_floor, "v22.23.2"), (bad_broken, "failed `--version`")):
                _reset_disk()
                _write_local(None, str(bad_stub))
                with (
                    mock.patch("agent_pack.apply.resolve_trusted_node", return_value=None),
                    mock.patch(
                        "agent_pack.apply.subprocess.run",
                        side_effect=AssertionError("No live CLI or npm calls allowed when Node preflight fails"),
                    ),
                    self.assertRaises(RuntimeError) as ctx,
                ):
                    apply_instance(
                        "nova",
                        config_root=cfg_root,
                        service_dir=svc_dir,
                        manage_services=False,
                        use_live_cli=True,
                        run_npm=True,
                        agent_pack_bin="/usr/local/bin/agent-pack",
                        platform_override="linux",
                    )
                self.assertIn("[integrations.ado_config].node_bin", str(ctx.exception))
                self.assertIn(expected_token, str(ctx.exception))
                self.assertEqual((ai_home / "config.json").read_bytes(), orig_cfg)
                self.assertEqual((ai_home / "engine" / "runtime.json").read_bytes(), orig_rt)
                self.assertEqual((vigil_home / "vigil.toml").read_bytes(), orig_vigil)
                self.assertEqual((inst_cfg / "state.json").read_bytes(), orig_state)
                self.assertEqual(list((ai_home / "secrets").iterdir()), [])
                self.assertFalse((ai_home / "tools").exists())
                self.assertEqual(existing_unit.read_bytes(), sentinel_unit)

    def test_noncompliant_executable_global_node_bin_falls_back_or_refuses_zero_mutations(self) -> None:
        from agent_pack.node_runtime import ResolvedNode

        def _make_stub(path: Path, body: str) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
            return path

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ai_home, vigil_home, cfg_root, svc_dir = root / "ai", root / "vigil", root / "cfg", root / "services"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "secrets").mkdir(parents=True)
            vigil_home.mkdir(parents=True)
            inst_cfg = cfg_root / "nova"
            inst_cfg.mkdir(parents=True)
            svc_dir.mkdir(parents=True)

            orig_cfg = json.dumps({"revision": 1, "config": {"instructions": "keep", "tool_connections": []}}).encode("utf-8")
            orig_rt = json.dumps({"trusted_mcp_readonly_urls": []}).encode("utf-8")
            orig_vigil = b"[daemon]\ninterval = 3600\n"
            orig_state = json.dumps({"pack_id": "microsoft"}).encode("utf-8")
            existing_plist = svc_dir / "io.constellation.nova-ado-mcp-bridge.plist"
            sentinel_plist = b"<plist><dict><key>Keep</key><true/></dict></plist>"

            def _reset_disk() -> None:
                (ai_home / "config.json").write_bytes(orig_cfg)
                (ai_home / "engine" / "runtime.json").write_bytes(orig_rt)
                (vigil_home / "vigil.toml").write_bytes(orig_vigil)
                (inst_cfg / "state.json").write_bytes(orig_state)
                existing_plist.write_bytes(sentinel_plist)
                if (ai_home / "tools").exists():
                    shutil.rmtree(ai_home / "tools")
                for p in (ai_home / "secrets").iterdir():
                    p.unlink()

            bad_v25 = _make_stub(root / "global-v25" / "bin" / "node", "#!/bin/sh\necho v25.0.0\n")
            _make_stub(root / "global-v25" / "bin" / "npm", "#!/bin/sh\n")
            bad_v22 = _make_stub(root / "global-v22" / "bin" / "node", "#!/bin/sh\necho v22.23.2\n")
            host_node = _make_stub(root / "trusted-host" / "bin" / "node", "#!/bin/sh\necho v26.15.1\n")
            host_npm = _make_stub(root / "trusted-host" / "bin" / "npm", "#!/bin/sh\n")
            host_resolved = ResolvedNode(path=host_node, exec_path=host_node, version=(26, 15, 1), version_str="v26.15.1")

            def _write_local(global_bin: str) -> None:
                (inst_cfg / "local.toml").write_text(
                    f'pack = "packs/microsoft"\n'
                    f'repo_path = {json.dumps(str(REPO_ROOT))}\n\n'
                    f'[instance]\nslug = "nova"\nname = "Nova"\n'
                    f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                    f'vigil_home = {json.dumps(str(vigil_home))}\n\n'
                    f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
                    f"[tools]\nnode_bin = {json.dumps(global_bin)}\n\n"
                    f"[integrations]\nworkiq = false\nado = true\n\n"
                    f'[integrations.ado_config]\norg = "myorg"\n',
                    encoding="utf-8",
                )

            # 1. Noncompliant global node_bin (v25.0.0) -> warns, falls back to host Node, and pairs npm with host Node (not bad_v25's npm!).
            _reset_disk()
            _write_local(str(bad_v25))
            npm_calls: list[tuple[list[str], dict[str, str]]] = []

            def _fake_npm(argv: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
                npm_calls.append((list(argv), dict(kw.get("env") or {})))  # type: ignore[arg-type]
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                mock.patch("agent_pack.apply.resolve_trusted_node", return_value=host_resolved),
                mock.patch("agent_pack.apply.subprocess.run", side_effect=_fake_npm),
            ):
                res_fb = apply_instance(
                    "nova",
                    config_root=cfg_root,
                    service_dir=svc_dir,
                    manage_services=False,
                    use_live_cli=False,
                    run_npm=True,
                    agent_pack_bin="/usr/local/bin/agent-pack",
                    platform_override="macos",
                )
            plist = plistlib.loads(existing_plist.read_bytes())
            self.assertIn(str(host_node), plist["ProgramArguments"])
            self.assertNotIn(str(bad_v25), plist["ProgramArguments"])
            notes_fb = "\n".join(res_fb.notes)
            self.assertIn("[tools].node_bin", notes_fb)
            self.assertIn("v25.0.0", notes_fb)
            self.assertEqual(len(npm_calls), 1)
            self.assertEqual(npm_calls[0][0][0], str(host_npm))

            # 2. Noncompliant global node_bin (v25.0.0 and v22.23.2) with NO compliant host Node -> refuses with ZERO mutations.
            for bad_stub, ver_tok in ((bad_v25, "v25.0.0"), (bad_v22, "v22.23.2")):
                _reset_disk()
                _write_local(str(bad_stub))
                with (
                    mock.patch("agent_pack.apply.resolve_trusted_node", return_value=None),
                    mock.patch(
                        "agent_pack.apply.subprocess.run",
                        side_effect=AssertionError("No live CLI or npm calls allowed when Node preflight fails"),
                    ),
                    self.assertRaises(RuntimeError) as ctx,
                ):
                    apply_instance(
                        "nova",
                        config_root=cfg_root,
                        service_dir=svc_dir,
                        manage_services=False,
                        use_live_cli=True,
                        run_npm=True,
                        agent_pack_bin="/usr/local/bin/agent-pack",
                        platform_override="macos",
                    )
                self.assertIn("[tools].node_bin", str(ctx.exception))
                self.assertIn(ver_tok, str(ctx.exception))
                self.assertEqual((ai_home / "config.json").read_bytes(), orig_cfg)
                self.assertEqual((ai_home / "engine" / "runtime.json").read_bytes(), orig_rt)
                self.assertEqual((vigil_home / "vigil.toml").read_bytes(), orig_vigil)
                self.assertEqual((inst_cfg / "state.json").read_bytes(), orig_state)
                self.assertEqual(list((ai_home / "secrets").iterdir()), [])
                self.assertFalse((ai_home / "tools").exists())
                self.assertEqual(existing_plist.read_bytes(), sentinel_plist)


if __name__ == "__main__":
    unittest.main()
