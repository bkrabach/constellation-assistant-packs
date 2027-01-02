"""Tests for idle-safe, self-healing automated upgrades triggered by `agent-pack sync`."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from agent_pack.auto_upgrade import (
    UV_TOOL_STAMP_NAME,
    IdleCheckResult,
    _auto_upgrade_agent_pack_tool,
    check_instance_idle,
    run_auto_upgrade,
)
from agent_pack.pack import LocalConfig, load_local_config
from agent_pack.sync import sync_instance
from agent_pack.upgrade import ComponentVersion, UpgradeReport, UpgradeStepResult

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_local(root: Path, sync_toml: str = "") -> tuple[LocalConfig, Path]:
    cfg_root = root / "cfg"
    cfg_dir = cfg_root / "nova"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    ai_home = root / "ai"
    vigil_home = root / "vigil"
    ai_home.mkdir(exist_ok=True)
    vigil_home.mkdir(exist_ok=True)
    toml_path = cfg_dir / "local.toml"
    toml_path.write_text(
        f'pack = "packs/microsoft"\nrepo_path = "{REPO_ROOT}"\n\n'
        f'[instance]\nslug = "nova"\nname = "Nova"\n'
        f'agent_instance_home = "{ai_home}"\nvigil_home = "{vigil_home}"\n\n'
        f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
        f'[sync]\n{sync_toml}\n'
        f'[integrations]\nworkiq = true\n',
        encoding="utf-8",
    )
    return load_local_config(toml_path), cfg_root


class AutoUpgradeTests(unittest.TestCase):
    def test_idle_check_detects_busy_instance_busy_vigil_and_broken_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local, _ = _make_local(root)
            inst_bin = local.agent_instance_home / "bin" / "agent-instance"
            vigil_bin = local.vigil_home / "venv" / "bin" / "vigil"
            inst_bin.parent.mkdir(parents=True)
            vigil_bin.parent.mkdir(parents=True)
            inst_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            vigil_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            class _Proc:
                def __init__(self, rc: int, out: str) -> None:
                    self.returncode = rc
                    self.stdout = out
                    self.stderr = ""

            # 1. AgentInstance active_prompts > 0 -> busy (not broken).
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                return_value=_Proc(0, json.dumps({"active_prompts": 1, "draining": False})),
            ):
                r1 = check_instance_idle(local)
            self.assertFalse(r1.idle)
            self.assertFalse(r1.broken)
            self.assertIn("active prompt", r1.reason)

            # 2. AgentInstance idle, Vigil running_turns > 0 -> busy.
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=[
                    _Proc(0, json.dumps({"active_prompts": 0, "draining": False})),
                    _Proc(0, json.dumps({"running_turns": 1, "self_status": {"active_turns": 1, "safe_idle": False}})),
                ],
            ):
                r2 = check_instance_idle(local)
            self.assertFalse(r2.idle)
            self.assertFalse(r2.broken)

            # 3. Vigil daemon crashed (exit 1) -> broken=True (self-heal immediately!).
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=[
                    _Proc(0, json.dumps({"active_prompts": 0, "draining": False})),
                    _Proc(1, ""),
                ],
            ):
                r3 = check_instance_idle(local)
            self.assertTrue(r3.idle)
            self.assertTrue(r3.broken)

            # 4. Both idle -> idle=True, broken=False.
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=[
                    _Proc(0, json.dumps({"active_prompts": 0, "draining": False})),
                    _Proc(0, json.dumps({"running_turns": 0, "self_status": {"active_turns": 0, "safe_idle": True}})),
                ],
            ):
                r4 = check_instance_idle(local)
            self.assertTrue(r4.idle)
            self.assertFalse(r4.broken)

    def test_auto_upgrade_defers_when_busy_then_upgrades_immediately_once_idle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local, cfg_root = _make_local(root, "interval_seconds = 300\nauto_upgrade = true\nupgrade_check_interval_seconds = 600\n")
            state: dict = {}

            outdated_cv = [
                ComponentVersion("workiq-mcp-bridge", "0.1.0", "0.2.0", "outdated", "/x", "0.1.0 -> 0.2.0 available")
            ]
            upgraded_calls: list[list[str]] = []

            def fake_upgrade(slug, *, components=None, **_kw):
                upgraded_calls.append(list(components or []))
                return UpgradeReport(
                    slug=slug,
                    dry_run=False,
                    steps=[UpgradeStepResult("workiq-mcp-bridge", "upgraded", "0.1.0", "0.2.0", "ok")],
                )

            with patch("agent_pack.auto_upgrade.check_component_versions", return_value=outdated_cv), \
                 patch("agent_pack.auto_upgrade.check_teams_workiq_adapter", return_value=None), \
                 patch("agent_pack.auto_upgrade.check_agent_pack_install", return_value={"name": "version:agent-pack", "ok": True, "detail": "ok"}), \
                 patch("agent_pack.auto_upgrade._wait_for_workiq_health"), \
                 patch("agent_pack.auto_upgrade.upgrade_instance", side_effect=fake_upgrade):
                # 1. Busy -> deferred without calling upgrade_instance.
                r_busy = run_auto_upgrade(
                    local,
                    state,
                    config_root=cfg_root,
                    idle_checker=lambda _loc: IdleCheckResult(False, False, "Vigil busy"),
                )
                self.assertEqual(r_busy.status, "deferred_busy")
                self.assertTrue(state.get("pending_upgrade"))
                self.assertEqual(upgraded_calls, [])

                # 2. Next tick immediately (even within 600s window because pending_upgrade=True) once idle -> upgrades!
                r_idle = run_auto_upgrade(
                    local,
                    state,
                    config_root=cfg_root,
                    idle_checker=lambda _loc: IdleCheckResult(True, False, "idle"),
                )
                self.assertEqual(r_idle.status, "upgraded")
                self.assertEqual(upgraded_calls, [["workiq-mcp-bridge"]])
                self.assertNotIn("pending_upgrade", state)
                self.assertIn("last_auto_upgrade_at", state)

    def test_auto_upgrade_heals_broken_agent_and_respects_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local, cfg_root = _make_local(root, "auto_upgrade = true\n")
            state: dict = {}
            outdated_cv = [ComponentVersion("vigil", "0.1.35", "0.1.36", "outdated", "/x", "0.1.35 -> 0.1.36")]

            with patch("agent_pack.auto_upgrade.check_component_versions", return_value=outdated_cv), \
                 patch("agent_pack.auto_upgrade.check_teams_workiq_adapter", return_value=None), \
                 patch("agent_pack.auto_upgrade.check_agent_pack_install", return_value={"name": "version:agent-pack", "ok": True, "detail": "ok"}), \
                 patch("agent_pack.auto_upgrade._wait_for_vigil_ready"), \
                 patch(
                     "agent_pack.auto_upgrade.upgrade_instance",
                     return_value=UpgradeReport(
                         slug="nova",
                         dry_run=False,
                         steps=[UpgradeStepResult("vigil", "upgraded", "0.1.35", "0.1.36", "ok")],
                     ),
                 ):
                r_heal = run_auto_upgrade(
                    local,
                    state,
                    config_root=cfg_root,
                    idle_checker=lambda _loc: IdleCheckResult(True, True, "Vigil unresponsive"),
                )
            self.assertEqual(r_heal.status, "upgraded")
            self.assertIn("Auto-healed broken instance", r_heal.detail)
            self.assertTrue(state["last_auto_upgrade"]["broken_heal"])

            # Opt-out via auto_upgrade = false skips immediately.
            local_off, cfg_root_off = _make_local(root / "off", "auto_upgrade = false\n")
            r_off = run_auto_upgrade(local_off, {}, config_root=cfg_root_off)
            self.assertEqual(r_off.status, "skipped")

    @staticmethod
    def _init_pack_git_repo(repo: Path, *, with_packs: bool = False) -> str:
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "pyproject.toml").write_text(
            '[project]\nname = "constellation-agent-pack"\nversion = "0.3.0"\n',
            encoding="utf-8",
        )
        if with_packs:
            shutil.copytree(REPO_ROOT / "packs", repo / "packs")
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    @staticmethod
    def _make_uv_tool_venv(root: Path, direct_url: dict | None = None) -> tuple[Path, Path]:
        venv_dir = root / "uv" / "tools" / "constellation-agent-pack"
        mod_file = venv_dir / "lib" / "python3.13" / "site-packages" / "agent_pack" / "auto_upgrade.py"
        mod_file.parent.mkdir(parents=True, exist_ok=True)
        mod_file.write_text("# stub\n", encoding="utf-8")
        (venv_dir / "uv-receipt.toml").write_text(
            '[tool]\nrequirements = [{ name = "constellation-agent-pack" }]\n',
            encoding="utf-8",
        )
        if direct_url is not None:
            dist_dir = venv_dir / "lib" / "python3.13" / "site-packages" / "constellation_agent_pack-0.3.0.dist-info"
            dist_dir.mkdir(parents=True, exist_ok=True)
            (dist_dir / "direct_url.json").write_text(json.dumps(direct_url), encoding="utf-8")
        return venv_dir, mod_file

    def test_uv_tool_auto_upgrade_runs_once_per_head_and_zero_subprocesses_when_idle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "pack-repo"
            sha1 = self._init_pack_git_repo(repo)
            venv_dir, mod_file = self._make_uv_tool_venv(
                root, direct_url={"url": repo.as_uri(), "dir_info": {}}
            )

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="Installed 1 executable\n", stderr="")

            # 1. First tick (no stamp yet, file:// without vcs_info) -> upgrades once and writes stamp.
            with patch("agent_pack.auto_upgrade.subprocess.run", side_effect=fake_run):
                st1, det1 = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st1, "upgraded")
            self.assertIn(sha1[:7], det1)
            self.assertEqual(calls, [["/usr/bin/uv", "tool", "install", "--reinstall", "--force", str(repo.resolve())]])
            stamp_data = json.loads((venv_dir / UV_TOOL_STAMP_NAME).read_text(encoding="utf-8"))
            self.assertEqual(stamp_data["head"], sha1)

            # 2. Subsequent idle tick (HEAD unchanged) -> ZERO subprocess invocations!
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=AssertionError("idle tick must invoke 0 subprocesses"),
            ):
                st2, det2 = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st2, "up_to_date")
            self.assertIn(sha1[:7], det2)

            # 3. Repo HEAD advances -> upgrades once to new HEAD and updates stamp.
            (repo / "README.md").write_text("v2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "advance"], check=True, capture_output=True)
            sha2 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            self.assertNotEqual(sha1, sha2)

            with patch("agent_pack.auto_upgrade.subprocess.run", side_effect=fake_run):
                st3, det3 = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st3, "upgraded")
            self.assertIn(sha2[:7], det3)
            self.assertEqual(len(calls), 2)

            # 4. Next idle tick at sha2 -> ZERO subprocess invocations!
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=AssertionError("idle tick after upgrade must invoke 0 subprocesses"),
            ):
                st4, _ = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st4, "up_to_date")

    def test_uv_tool_git_vcs_info_skips_when_matching_and_upgrades_on_advance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "pack-repo"
            sha1 = self._init_pack_git_repo(repo)
            venv_dir, mod_file = self._make_uv_tool_venv(
                root,
                direct_url={
                    "url": "https://github.com/bkrabach/constellation-assistant-packs",
                    "vcs_info": {"vcs": "git", "commit_id": sha1},
                },
            )

            # Matching vcs_info.commit_id with NO stamp file -> 0 subprocesses!
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=AssertionError("matching vcs_info must invoke 0 subprocesses"),
            ):
                st1, _ = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st1, "up_to_date")
            self.assertFalse((venv_dir / UV_TOOL_STAMP_NAME).exists())

            # Advance HEAD -> upgrades once and records stamp.
            (repo / "README.md").write_text("newer\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "newer"], check=True, capture_output=True)
            sha2 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            with patch("agent_pack.auto_upgrade.subprocess.run", side_effect=fake_run):
                st2, det2 = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st2, "upgraded")
            self.assertIn(sha2[:7], det2)
            self.assertEqual(len(calls), 1)

    def test_editable_install_and_non_uv_tool_editable_self_heal_remain_intact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "pack-repo"
            self._init_pack_git_repo(repo)
            venv_dir, mod_file = self._make_uv_tool_venv(
                root, direct_url={"url": repo.as_uri(), "dir_info": {"editable": True}}
            )

            # 1. Running from inside repo_root -> skipped with 0 subprocesses.
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=AssertionError("editable install must invoke 0 subprocesses"),
            ):
                st_in, det_in = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=repo / "src" / "agent_pack" / "auto_upgrade.py"
                )
            self.assertEqual(st_in, "skipped")
            self.assertIn("editable", det_in)

            # 2. uv tool venv with dir_info.editable=True -> skipped with 0 subprocesses.
            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                side_effect=AssertionError("editable direct_url must invoke 0 subprocesses"),
            ):
                st_ed, det_ed = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file
                )
            self.assertEqual(st_ed, "skipped")
            self.assertIn("editable", det_ed)

            # 3. Non-uv-tool non-editable install still runs existing _self_heal_agent_pack_editable path.
            local, cfg_root = _make_local(root, "auto_upgrade = true\n")
            state: dict = {}
            with patch("agent_pack.auto_upgrade._auto_upgrade_agent_pack_tool", return_value=("skipped", "not a uv tool install")), \
                 patch("agent_pack.auto_upgrade._is_uv_tool_venv", return_value=False), \
                 patch("agent_pack.auto_upgrade.check_component_versions", return_value=[]), \
                 patch("agent_pack.auto_upgrade.check_teams_workiq_adapter", return_value=None), \
                 patch(
                     "agent_pack.auto_upgrade.check_agent_pack_install",
                     return_value={"name": "version:agent-pack", "ok": False, "detail": "0.1.0 -> 0.3.0 (non-editable)"},
                 ), \
                 patch("agent_pack.auto_upgrade._self_heal_agent_pack_editable", return_value=(True, "reinstalled editable")) as m_heal:
                res = run_auto_upgrade(
                    local,
                    state,
                    config_root=cfg_root,
                    idle_checker=lambda _loc: IdleCheckResult(True, False, "idle"),
                )
            self.assertEqual(res.status, "upgraded")
            self.assertEqual(res.upgraded, ["agent-pack (editable)"])
            m_heal.assert_called_once()

    def test_failed_uv_tool_upgrade_is_non_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "pack-repo"
            self._init_pack_git_repo(repo)
            venv_dir, mod_file = self._make_uv_tool_venv(
                root, direct_url={"url": repo.as_uri(), "dir_info": {}}
            )

            with patch(
                "agent_pack.auto_upgrade.subprocess.run",
                return_value=subprocess.CompletedProcess(["uv"], 1, stdout="", stderr="uv failed: network error"),
            ):
                st_err, det_err = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st_err, "failed")
            self.assertIn("network error", det_err)
            self.assertFalse((venv_dir / UV_TOOL_STAMP_NAME).exists())

            with patch("agent_pack.auto_upgrade.subprocess.run", side_effect=subprocess.TimeoutExpired(["uv"], 90)):
                st_to, _ = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file, uv_bin="/usr/bin/uv"
                )
            self.assertEqual(st_to, "failed")
            self.assertFalse((venv_dir / UV_TOOL_STAMP_NAME).exists())

            with patch("agent_pack.auto_upgrade.shutil.which", return_value=None):
                st_missing, det_missing = _auto_upgrade_agent_pack_tool(
                    repo, sys_prefix=venv_dir, module_file=mod_file
                )
            self.assertEqual(st_missing, "failed")
            self.assertIn("uv not found", det_missing)

    def test_sync_instance_uv_tool_failure_is_non_fatal_and_idle_tick_skips_uv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            origin, upstream, clone = root / "origin.git", root / "upstream", root / "clone"
            subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], check=True, capture_output=True)
            self._init_pack_git_repo(upstream, with_packs=True)
            subprocess.run(["git", "-C", str(upstream), "remote", "add", "origin", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(upstream), "push", "-u", "origin", "main"], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(origin), str(clone)], check=True, capture_output=True)

            venv_dir, mod_file = self._make_uv_tool_venv(
                root, direct_url={"url": clone.as_uri(), "dir_info": {}}
            )
            ai_home, vigil_home, cfg_root = root / "ai", root / "vigil", root / "cfg"
            (ai_home / "engine").mkdir(parents=True)
            (ai_home / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")
            (ai_home / "engine" / "runtime.json").write_text(json.dumps({"trusted_mcp_readonly_urls": []}), encoding="utf-8")
            vigil_home.mkdir(parents=True)
            (vigil_home / "vigil.toml").write_text("schema = 1\n", encoding="utf-8")
            (cfg_root / "nova").mkdir(parents=True)
            (cfg_root / "nova" / "local.toml").write_text(
                f'pack = "packs/personal-assistant"\nrepo_path = {json.dumps(str(clone))}\n'
                f'[instance]\nslug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = {json.dumps(str(ai_home))}\n'
                f'vigil_home = {json.dumps(str(vigil_home))}\n'
                f'[owner]\nname = "Alex"\ntimezone = "UTC"\n'
                f'[sync]\nauto_upgrade = true\nupgrade_check_interval_seconds = 3600\n'
                f'[integrations]\nworkiq = false\n',
                encoding="utf-8",
            )

            real_tool = _auto_upgrade_agent_pack_tool
            orig_run = subprocess.run
            uv_calls: list[list[str]] = []
            uv_mode = {"rc": 1, "stderr": "boom"}

            def _wrapped_tool(repo_root: Path, **kw: object) -> tuple[str, str]:
                return real_tool(
                    repo_root,
                    repo_head=kw.get("repo_head"),  # type: ignore[arg-type]
                    timeout_s=kw.get("timeout_s", 90.0),  # type: ignore[arg-type]
                    sys_prefix=venv_dir,
                    module_file=mod_file,
                    uv_bin="/usr/bin/uv",
                )

            def _intercept_uv(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
                if cmd and cmd[0] == "/usr/bin/uv":
                    uv_calls.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, int(uv_mode["rc"]), stdout="", stderr=str(uv_mode["stderr"]))
                return orig_run(cmd, **kw)  # type: ignore[arg-type]

            sync_kw = dict(
                config_root=cfg_root,
                launch_agents_dir=root / "svc",
                manage_launchd=False,
                run_npm=False,
                agent_pack_bin="/usr/local/bin/agent-pack",
                auto_upgrade=True,
            )

            with patch("agent_pack.auto_upgrade._auto_upgrade_agent_pack_tool", side_effect=_wrapped_tool), \
                 patch("subprocess.run", side_effect=_intercept_uv), \
                 patch("agent_pack.auto_upgrade.check_component_versions", return_value=[]), \
                 patch("agent_pack.auto_upgrade.check_teams_workiq_adapter", return_value=None):
                # 1. Failing uv does not crash sync_instance and does not stamp.
                s_fail = sync_instance("nova", **sync_kw)
                self.assertEqual(s_fail.status, "updated")
                assert s_fail.upgrade is not None
                self.assertEqual(s_fail.upgrade.status, "failed")
                self.assertEqual(len(uv_calls), 1)
                self.assertFalse((venv_dir / UV_TOOL_STAMP_NAME).exists())

                # 2. Healthy uv upgrades once and writes stamp (even within 3600s check interval).
                uv_mode.update(rc=0, stderr="")
                s_ok = sync_instance("nova", **sync_kw)
                self.assertEqual(s_ok.status, "up_to_date")
                assert s_ok.upgrade is not None
                self.assertEqual(s_ok.upgrade.status, "upgraded")
                self.assertEqual(len(uv_calls), 2)

                # 3. Subsequent idle tick invokes ZERO uv subprocesses.
                s_idle = sync_instance("nova", **sync_kw)
                self.assertEqual(s_idle.status, "up_to_date")
                assert s_idle.upgrade is not None
                self.assertEqual(s_idle.upgrade.status, "skipped")
                self.assertEqual(len(uv_calls), 2)


if __name__ == "__main__":
    unittest.main()
