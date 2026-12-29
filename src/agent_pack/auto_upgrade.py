"""Idle-safe, self-healing automated upgrades triggered by `agent-pack sync`.

Design:
- Runs automatically on the background `agent-pack sync` cadence (no agent involvement
  and no human approval gate required).
- Checks live activity on both AgentInstance (`active_prompts`, `draining`) and Vigil
  (`running_turns`, `self_status.active_turns`, `self_status.safe_idle`) before
  restarting any component.
- If a user turn or wake is in flight, defers cleanly (`deferred_busy`) and retries
  on the next 5-minute sync tick.
- If the agent/daemon is broken or unresponsive, upgrades immediately without waiting
  for `safe_idle` so broken agents self-heal automatically.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import urllib.request
from typing import Any, Callable, Iterator

from .pack import LocalConfig
from .platform import detect_platform
from .runtime_checks import (
    TEAMS_WORKIQ_REPO,
    _discover_teams_workiq_python,
    check_agent_pack_install,
    check_teams_workiq_adapter,
)
from .upgrade import (
    ComponentVersion,
    _http_get_bytes,
    _http_get_text,
    _pip_install_git,
    _restart_service,
    check_component_versions,
    upgrade_instance,
)

# Safest upgrade order: least-disruptive sidecars first, then Vigil/runtime, then Slack.
UPGRADE_ORDER: tuple[str, ...] = (
    "workiq-mcp-bridge",
    "vigil",
    "agent-runtime",
    "slack-connector",
)


@dataclass(frozen=True)
class IdleCheckResult:
    idle: bool
    broken: bool
    reason: str


@dataclass
class AutoUpgradeResult:
    status: str  # "up_to_date" | "upgraded" | "deferred_busy" | "skipped" | "partial" | "failed"
    detail: str
    upgraded: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    deferred_reason: str = ""


@contextmanager
def _nonblocking_lock(lock_path: Path) -> Iterator[bool]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    try:
        if os.name == "posix":
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                acquired = False
        else:
            acquired = True
        yield acquired
    finally:
        if acquired and os.name == "posix":
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _vigil_bin(vigil_home: Path, plat: str) -> Path:
    return vigil_home / "venv" / ("Scripts/vigil.exe" if plat == "windows" else "bin/vigil")


def _instance_bin(agent_instance_home: Path, plat: str) -> Path:
    return agent_instance_home / "bin" / ("agent-instance.exe" if plat == "windows" else "agent-instance")


def _check_agent_instance_busy(local: LocalConfig, plat: str, timeout_s: float) -> IdleCheckResult | None:
    inst_exe = _instance_bin(local.agent_instance_home, plat)
    if not inst_exe.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(inst_exe), "--home", str(local.agent_instance_home), "api", "GET", "/api/v1/updates"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        doc = json.loads(proc.stdout)
        if not isinstance(doc, dict):
            return None
        active_prompts = int(doc.get("active_prompts") or 0)
        if active_prompts > 0:
            return IdleCheckResult(False, False, f"AgentInstance has {active_prompts} active prompt(s)")
        if bool(doc.get("draining")):
            return IdleCheckResult(False, False, "AgentInstance is currently draining for its own update")
    except Exception:
        return None
    return None


def check_instance_idle(local: LocalConfig, *, timeout_s: float = 5.0) -> IdleCheckResult:
    """Return whether the instance is safe to restart (idle) or broken (self-heal immediately)."""
    plat = detect_platform()
    busy = _check_agent_instance_busy(local, plat, timeout_s)
    if busy is not None:
        return busy

    vigil_exe = _vigil_bin(local.vigil_home, plat)
    if not vigil_exe.is_file():
        return IdleCheckResult(True, True, "Vigil executable missing; proceeding to self-heal")

    try:
        proc = subprocess.run(
            [str(vigil_exe), "--home", str(local.vigil_home), "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except Exception as exc:
        return IdleCheckResult(True, True, f"Vigil status unreachable ({exc}); proceeding to self-heal")

    if proc.returncode != 0 or not proc.stdout.strip():
        return IdleCheckResult(True, True, "Vigil daemon unresponsive; proceeding to self-heal")

    try:
        data = json.loads(proc.stdout)
    except Exception:
        return IdleCheckResult(True, True, "Vigil status returned invalid JSON; proceeding to self-heal")

    running_turns = int(data.get("running_turns") or 0)
    self_status = data.get("self_status") if isinstance(data.get("self_status"), dict) else {}
    active_turns = int(self_status.get("active_turns") or 0)
    safe_idle = self_status.get("safe_idle")
    if running_turns > 0 or active_turns > 0 or safe_idle is False:
        turns = max(running_turns, active_turns)
        return IdleCheckResult(False, False, f"Vigil busy (active_turns={turns}, safe_idle={safe_idle})")

    return IdleCheckResult(True, False, "idle")


def _wait_for_workiq_health(local: LocalConfig, timeout_s: float = 12.0) -> None:
    port = int(local.integration_config("workiq").get("port") or 47910)
    url = f"http://127.0.0.1:{port}/health"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.5)


def _wait_for_vigil_ready(local: LocalConfig, plat: str, timeout_s: float = 12.0) -> None:
    vigil_exe = _vigil_bin(local.vigil_home, plat)
    if not vigil_exe.is_file():
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            proc = subprocess.run(
                [str(vigil_exe), "--home", str(local.vigil_home), "status", "--json"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            if proc.returncode == 0:
                return
        except Exception:
            pass
        time.sleep(0.5)


def _trigger_instance_updates_check(local: LocalConfig, plat: str) -> None:
    """Nudge AgentInstance's own host updater (`when_idle`) so it checks on the faster sync cadence."""
    inst_exe = _instance_bin(local.agent_instance_home, plat)
    if not inst_exe.is_file():
        return
    try:
        subprocess.run(
            [str(inst_exe), "--home", str(local.agent_instance_home), "updates", "check"],
            capture_output=True,
            text=True,
            timeout=10.0,
        )
    except Exception:
        pass


def _upgrade_teams_workiq_adapter(plat: str, timeout_s: float) -> tuple[bool, str]:
    py_bin, _state_dir = _discover_teams_workiq_python(plat)
    if py_bin is None or not py_bin.is_file():
        return False, "Teams WorkIQ adapter Python interpreter not found"
    try:
        _pip_install_git(
            py_bin,
            f"https://github.com/{TEAMS_WORKIQ_REPO}.git",
            "amplifier-acp-teams-workiq",
            timeout_s,
        )
        _restart_service(
            plat,
            ("io.constellation.teams-workiq-adapter",),
            "amplifier-acp-teams-workiq.service",
        )
        return True, "upgraded and restarted"
    except Exception as exc:
        return False, str(exc)


def _self_heal_agent_pack_editable(local: LocalConfig, timeout_s: float) -> tuple[bool, str]:
    uv_bin = shutil.which("uv")
    repo_root = local.repo_path.resolve()
    try:
        if uv_bin:
            proc = subprocess.run(
                [uv_bin, "pip", "install", "--python", sys.executable, "-e", str(repo_root)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if proc.returncode == 0:
                return True, "reinstalled editable"
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "-e", str(repo_root)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if proc.returncode == 0:
            return True, "reinstalled editable"
        return False, (proc.stderr or proc.stdout).strip()[-200:] or f"exit {proc.returncode}"
    except Exception as exc:
        return False, str(exc)


def _should_check_now(local: LocalConfig, state: dict[str, Any], force_check: bool) -> bool:
    if force_check or bool(state.get("pending_upgrade")):
        return True
    last_raw = state.get("last_upgrade_check_at")
    if not last_raw:
        return True
    try:
        last_dt = datetime.fromisoformat(str(last_raw))
        elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
        return elapsed >= max(60, int(local.upgrade_check_interval_seconds))
    except Exception:
        return True


def _collect_outdated(
    local: LocalConfig,
    *,
    timeout_s: float,
    fetch: Callable[[str, float], str],
) -> tuple[list[ComponentVersion], bool, bool]:
    versions = check_component_versions(local, check_remote=True, timeout_s=min(timeout_s, 15.0), fetcher=fetch)
    outdated_core = [v for v in versions if v.status == "outdated"]

    teams_outdated = False
    teams_check = check_teams_workiq_adapter(local, timeout_s=min(timeout_s, 8.0), fetcher=fetch)
    if teams_check is not None and not teams_check["ok"] and "->" in str(teams_check.get("detail") or ""):
        teams_outdated = True

    ap_check = check_agent_pack_install(local, timeout_s=min(timeout_s, 8.0), fetcher=fetch)
    ap_non_editable_outdated = (not ap_check["ok"]) and ("non-editable" in str(ap_check.get("detail") or ""))

    return outdated_core, teams_outdated, ap_non_editable_outdated


def _execute_upgrades(
    local: LocalConfig,
    plat: str,
    *,
    outdated_core: list[ComponentVersion],
    teams_outdated: bool,
    ap_non_editable_outdated: bool,
    config_root: Path | None,
    timeout_s: float,
    fetch: Callable[[str, float], str],
    bytes_fetch: Callable[[str, float], bytes],
) -> tuple[list[str], list[str]]:
    upgraded: list[str] = []
    failed: list[str] = []

    outdated_names = {v.name for v in outdated_core}
    for comp in (c for c in UPGRADE_ORDER if c in outdated_names):
        rep = upgrade_instance(
            local.slug,
            components=[comp],
            dry_run=False,
            force=False,
            config_root=config_root,
            timeout_s=timeout_s,
            fetcher=fetch,
            bytes_fetcher=bytes_fetch,
        )
        step = rep.steps[0] if rep.steps else None
        if step and step.action == "upgraded":
            upgraded.append(f"{comp} ({step.before or '?'} -> {step.after or '?'})")
            if comp == "workiq-mcp-bridge":
                _wait_for_workiq_health(local)
            elif comp in ("vigil", "agent-runtime"):
                _wait_for_vigil_ready(local, plat)
        elif step and step.action == "failed":
            failed.append(f"{comp}: {step.detail}")

    if teams_outdated:
        ok, detail = _upgrade_teams_workiq_adapter(plat, timeout_s)
        (upgraded if ok else failed).append("teams-workiq-adapter" if ok else f"teams-workiq-adapter: {detail}")

    if ap_non_editable_outdated:
        ok, detail = _self_heal_agent_pack_editable(local, timeout_s)
        (upgraded if ok else failed).append("agent-pack (editable)" if ok else f"agent-pack: {detail}")

    return upgraded, failed


def _summarize_upgrade_outcome(
    upgraded: list[str], failed: list[str], *, broken_heal: bool
) -> AutoUpgradeResult:
    if upgraded and not failed:
        prefix = "Auto-healed broken instance: " if broken_heal else "Auto-upgraded: "
        return AutoUpgradeResult("upgraded", prefix + ", ".join(upgraded), upgraded=upgraded)
    if upgraded and failed:
        return AutoUpgradeResult(
            "partial",
            f"Upgraded {', '.join(upgraded)}; failed: {'; '.join(failed)}",
            upgraded=upgraded,
            failed=failed,
        )
    if failed:
        return AutoUpgradeResult("failed", "; ".join(failed), failed=failed)
    return AutoUpgradeResult("up_to_date", "No upgrades applied")


def run_auto_upgrade(
    local: LocalConfig,
    state: dict[str, Any],
    *,
    config_root: Path | None = None,
    force_check: bool = False,
    timeout_s: float = 90.0,
    fetcher: Callable[[str, float], str] | None = None,
    bytes_fetcher: Callable[[str, float], bytes] | None = None,
    idle_checker: Callable[[LocalConfig], IdleCheckResult] | None = None,
) -> AutoUpgradeResult:
    """Check for outdated components and upgrade automatically once idle (or immediately if broken)."""
    if not local.auto_upgrade:
        return AutoUpgradeResult("skipped", "auto_upgrade disabled in local.toml")
    if not _should_check_now(local, state, force_check):
        return AutoUpgradeResult("skipped", "upgrade check interval not yet elapsed")

    lock_dir = (config_root / local.slug) if config_root else local.agent_instance_home
    with _nonblocking_lock(lock_dir / "auto-upgrade.lock") as locked:
        if not locked:
            return AutoUpgradeResult("skipped", "another upgrade is already running")

        fetch = fetcher or _http_get_text
        bytes_fetch = bytes_fetcher or _http_get_bytes
        plat = detect_platform()

        _trigger_instance_updates_check(local, plat)
        state["last_upgrade_check_at"] = datetime.now(timezone.utc).isoformat()

        outdated_core, teams_outdated, ap_non_editable_outdated = _collect_outdated(
            local, timeout_s=timeout_s, fetch=fetch
        )
        pending_names = [v.name for v in outdated_core]
        if teams_outdated:
            pending_names.append("teams-workiq-adapter")
        if ap_non_editable_outdated:
            pending_names.append("agent-pack")

        if not pending_names:
            for k in ("pending_upgrade", "pending_upgrade_components", "pending_upgrade_reason"):
                state.pop(k, None)
            return AutoUpgradeResult("up_to_date", "All components up to date")

        idle_res = (idle_checker or check_instance_idle)(local)
        if not idle_res.idle and not idle_res.broken:
            state["pending_upgrade"] = True
            state["pending_upgrade_components"] = pending_names
            state["pending_upgrade_reason"] = idle_res.reason
            return AutoUpgradeResult(
                status="deferred_busy",
                detail=f"Deferred upgrade of {', '.join(pending_names)}: {idle_res.reason}",
                deferred_reason=idle_res.reason,
            )

        upgraded, failed = _execute_upgrades(
            local,
            plat,
            outdated_core=outdated_core,
            teams_outdated=teams_outdated,
            ap_non_editable_outdated=ap_non_editable_outdated,
            config_root=config_root,
            timeout_s=timeout_s,
            fetch=fetch,
            bytes_fetch=bytes_fetch,
        )

        if failed:
            state["pending_upgrade"] = True
            state["pending_upgrade_reason"] = "; ".join(failed)[:300]
        else:
            for k in ("pending_upgrade", "pending_upgrade_components", "pending_upgrade_reason"):
                state.pop(k, None)

        state["last_auto_upgrade_at"] = datetime.now(timezone.utc).isoformat()
        state["last_auto_upgrade"] = {"upgraded": upgraded, "failed": failed, "broken_heal": idle_res.broken}
        return _summarize_upgrade_outcome(upgraded, failed, broken_heal=idle_res.broken)
