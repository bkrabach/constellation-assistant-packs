"""Tests for idle-safe, self-healing automated upgrades triggered by `agent-pack sync`."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agent_pack.auto_upgrade import (
    IdleCheckResult,
    check_instance_idle,
    run_auto_upgrade,
)
from agent_pack.pack import LocalConfig, load_local_config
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
                 patch("agent_pack.auto_upgrade._trigger_instance_updates_check"), \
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
                 patch("agent_pack.auto_upgrade._trigger_instance_updates_check"), \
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


if __name__ == "__main__":
    unittest.main()
