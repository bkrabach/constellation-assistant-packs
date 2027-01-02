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
import importlib.metadata as importlib_metadata
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import tomllib
import urllib.request
from typing import Any, Callable, Iterator

logger = logging.getLogger(__name__)

UV_TOOL_STAMP_NAME = ".agent-pack-head.json"
_UV_TOOL_LOCK_NAME = ".constellation-agent-pack-upgrade.lock"
_AGENT_PACK_DIST_NAME = "constellation-agent-pack"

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


def _is_hex_sha(value: str) -> bool:
    s = value.strip()
    return 7 <= len(s) <= 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def _sha_matches(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    sa, sb = a.strip().lower(), b.strip().lower()
    if not (_is_hex_sha(sa) and _is_hex_sha(sb)):
        return False
    return sa.startswith(sb) or sb.startswith(sa)


def _resolve_git_dirs(repo_root: Path) -> tuple[Path, Path] | None:
    dot_git = repo_root / ".git"
    if dot_git.is_dir():
        return dot_git, dot_git
    if not dot_git.is_file():
        return None
    try:
        first_line = dot_git.read_text(encoding="utf-8").splitlines()[0].strip()
    except (OSError, IndexError):
        return None
    if not first_line.startswith("gitdir:"):
        return None
    raw_dir = first_line[len("gitdir:"):].strip()
    if not raw_dir:
        return None
    git_dir = Path(raw_dir)
    if not git_dir.is_absolute():
        git_dir = (repo_root / git_dir).resolve()
    common_dir = git_dir
    commondir_file = git_dir / "commondir"
    if commondir_file.is_file():
        try:
            raw_common = commondir_file.read_text(encoding="utf-8").strip()
            if raw_common:
                cand = Path(raw_common)
                common_dir = cand if cand.is_absolute() else (git_dir / cand).resolve()
        except OSError:
            pass
    return git_dir, common_dir


def _lookup_packed_ref(common_dir: Path, ref_name: str) -> str | None:
    packed = common_dir / "packed-refs"
    if not packed.is_file():
        return None
    try:
        for line in packed.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("^"):
                continue
            parts = s.split()
            if len(parts) >= 2 and parts[1] == ref_name and _is_hex_sha(parts[0]):
                return parts[0].lower()
    except OSError:
        return None
    return None


def _resolve_git_ref(git_dir: Path, common_dir: Path, ref_name: str) -> str | None:
    ref_path = Path(ref_name)
    if not ref_name or ref_path.is_absolute() or ".." in ref_path.parts:
        return None
    for base in (git_dir, common_dir):
        cand = base / ref_path
        if cand.is_file():
            try:
                sha = cand.read_text(encoding="utf-8").strip()
                if _is_hex_sha(sha):
                    return sha.lower()
            except OSError:
                pass
    return _lookup_packed_ref(common_dir, ref_name)


def _read_git_head_fast(repo_root: Path, *, timeout_s: float = 5.0) -> str | None:
    """Resolve `repo_root` HEAD SHA in pure Python (0 subprocesses) with `git` fallback."""
    dirs = _resolve_git_dirs(repo_root)
    if dirs is None:
        return None
    git_dir, common_dir = dirs
    try:
        head_text = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        head_text = ""

    if head_text.startswith("ref:"):
        resolved = _resolve_git_ref(git_dir, common_dir, head_text[4:].strip())
        if resolved:
            return resolved
    elif head_text and _is_hex_sha(head_text):
        return head_text.lower()

    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=min(timeout_s, 5.0),
        )
        out = proc.stdout.strip()
        return out.lower() if proc.returncode == 0 and _is_hex_sha(out) else None
    except Exception:
        return None


def _is_uv_tool_venv(venv_dir: Path) -> bool:
    parts_lower = tuple(p.lower() for p in venv_dir.parts)
    if len(parts_lower) >= 3 and parts_lower[-3:] == ("uv", "tools", _AGENT_PACK_DIST_NAME):
        return True
    receipt = venv_dir / "uv-receipt.toml"
    if receipt.is_file():
        try:
            return _AGENT_PACK_DIST_NAME in receipt.read_text(encoding="utf-8")
        except OSError:
            return False
    return False


def _repo_is_agent_pack(repo_root: Path) -> bool:
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        return False
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = data.get("project")
        return isinstance(project, dict) and project.get("name") == _AGENT_PACK_DIST_NAME
    except Exception:
        return False


def _parse_direct_url_json(raw: str | None) -> tuple[str | None, bool]:
    if not raw:
        return None, False
    try:
        doc = json.loads(raw)
    except Exception:
        return None, False
    if not isinstance(doc, dict):
        return None, False
    dir_info = doc.get("dir_info")
    is_editable = bool(isinstance(dir_info, dict) and dir_info.get("editable"))
    vcs_info = doc.get("vcs_info")
    commit_id = vcs_info.get("commit_id") if isinstance(vcs_info, dict) else None
    return (str(commit_id).strip() if isinstance(commit_id, str) and commit_id.strip() else None), is_editable


def _read_direct_url_meta(venv_dir: Path | None = None) -> tuple[str | None, bool]:
    """Return `(vcs_commit_id, is_editable)` from `constellation-agent-pack`'s `direct_url.json`."""
    if venv_dir is not None:
        for pat in (
            "lib/python*/site-packages/constellation_agent_pack-*.dist-info/direct_url.json",
            "Lib/site-packages/constellation_agent_pack-*.dist-info/direct_url.json",
        ):
            for du_file in sorted(venv_dir.glob(pat)):
                if du_file.is_file():
                    try:
                        return _parse_direct_url_json(du_file.read_text(encoding="utf-8"))
                    except OSError:
                        return None, False
        return None, False
    try:
        dist = importlib_metadata.distribution(_AGENT_PACK_DIST_NAME)
        return _parse_direct_url_json(dist.read_text("direct_url.json"))
    except Exception:
        return None, False


def _read_uv_tool_stamp(stamp_path: Path) -> dict[str, str] | None:
    if not stamp_path.is_file():
        return None
    try:
        data = json.loads(stamp_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("head"), str) and isinstance(data.get("repo"), str):
            return {"head": data["head"], "repo": data["repo"]}
    except Exception:
        return None
    return None


def _is_stamp_current(stamp: dict[str, str] | None, repo_root: Path, head: str) -> bool:
    return stamp is not None and stamp.get("repo") == str(repo_root) and _sha_matches(stamp.get("head"), head)


def _write_uv_tool_stamp(stamp_path: Path, repo_root: Path, head: str) -> None:
    payload = json.dumps({"repo": str(repo_root), "head": head}, sort_keys=True) + "\n"
    tmp_path = stamp_path.with_name(f".{stamp_path.name}.{os.getpid()}.tmp")
    try:
        stamp_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, stamp_path)
    except OSError as exc:
        logger.warning("Failed to write agent-pack uv tool stamp %s: %s", stamp_path, exc)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _run_uv_tool_reinstall(
    uv_exe: str,
    repo_root: Path,
    st_path: Path,
    lock_parent: Path,
    head: str,
    timeout_s: float,
) -> tuple[str, str]:
    try:
        with _nonblocking_lock(lock_parent / _UV_TOOL_LOCK_NAME) as locked:
            if not locked:
                return "skipped", "another agent-pack tool upgrade is already running"
            if _is_stamp_current(_read_uv_tool_stamp(st_path), repo_root, head):
                return "up_to_date", f"uv tool already at {head[:7]}"
            proc = subprocess.run(
                [uv_exe, "tool", "install", "--reinstall", "--force", str(repo_root)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()[-200:] or f"exit {proc.returncode}"
                logger.warning("agent-pack uv tool auto-upgrade failed: %s", err)
                return "failed", err
            _write_uv_tool_stamp(st_path, repo_root, head)
            return "upgraded", f"uv tool reinstalled at {head[:7]}"
    except Exception as exc:
        logger.warning("agent-pack uv tool auto-upgrade failed: %s", exc)
        return "failed", str(exc)


def _auto_upgrade_agent_pack_tool(
    pack_repo_root: Path,
    *,
    repo_head: str | None = None,
    timeout_s: float = 90.0,
    sys_prefix: Path | None = None,
    module_file: Path | None = None,
    stamp_path: Path | None = None,
    dist_meta: tuple[str | None, bool] | None = None,
    uv_bin: str | None = None,
) -> tuple[str, str]:
    """Upgrade a non-editable `uv tool` install of `constellation-agent-pack` when repo HEAD changes.

    Returns `(status, detail)` where status is `"upgraded" | "up_to_date" | "skipped" | "failed"`.
    Performs zero subprocess invocations on idle ticks when HEAD is unchanged or on editable installs.
    """
    repo_root = pack_repo_root.resolve()
    mod_path = (module_file or Path(__file__)).resolve()
    if mod_path.is_relative_to(repo_root):
        return "skipped", "editable install"

    venv_dir = (sys_prefix or Path(sys.prefix)).resolve()
    if not _is_uv_tool_venv(venv_dir):
        return "skipped", "not a uv tool install"

    vcs_commit, is_editable_meta = (
        dist_meta if dist_meta is not None else _read_direct_url_meta(venv_dir if sys_prefix is not None else None)
    )
    if is_editable_meta:
        return "skipped", "editable install"
    if not _repo_is_agent_pack(repo_root):
        return "skipped", f"{repo_root.name} is not {_AGENT_PACK_DIST_NAME}"

    head = (repo_head or "").strip().lower() or (_read_git_head_fast(repo_root) or "")
    if not _is_hex_sha(head):
        return "skipped", "pack repo HEAD unavailable"

    st_path = stamp_path or (venv_dir / UV_TOOL_STAMP_NAME)
    stamp = _read_uv_tool_stamp(st_path)
    if _is_stamp_current(stamp, repo_root, head) or (stamp is None and _sha_matches(vcs_commit, head)):
        return "up_to_date", f"uv tool already at {head[:7]}"

    uv_exe = uv_bin if uv_bin is not None else shutil.which("uv")
    if not uv_exe:
        msg = "uv not found on PATH; cannot auto-upgrade uv tool install"
        logger.warning("agent-pack auto-upgrade failed: %s", msg)
        return "failed", msg

    lock_parent = (
        stamp_path.parent
        if stamp_path is not None and not stamp_path.resolve().is_relative_to(venv_dir)
        else venv_dir.parent
    )
    return _run_uv_tool_reinstall(uv_exe, repo_root, st_path, lock_parent, head, timeout_s)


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
    skip_agent_pack_editable: bool = False,
) -> tuple[list[ComponentVersion], bool, bool]:
    versions = check_component_versions(local, check_remote=True, timeout_s=min(timeout_s, 15.0), fetcher=fetch)
    outdated_core = [v for v in versions if v.status == "outdated"]

    teams_outdated = False
    teams_check = check_teams_workiq_adapter(local, timeout_s=min(timeout_s, 8.0), fetcher=fetch)
    if teams_check is not None and not teams_check["ok"] and "->" in str(teams_check.get("detail") or ""):
        teams_outdated = True

    ap_non_editable_outdated = False
    if not skip_agent_pack_editable:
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


def _record_upgrade_state(
    state: dict[str, Any], upgraded: list[str], failed: list[str], *, broken_heal: bool
) -> None:
    state["last_auto_upgrade_at"] = datetime.now(timezone.utc).isoformat()
    state["last_auto_upgrade"] = {"upgraded": upgraded, "failed": failed, "broken_heal": broken_heal}


def _tool_only_or_default(
    state: dict[str, Any],
    tool_upgraded: list[str],
    tool_failed: list[str],
    default_status: str,
    default_detail: str,
) -> AutoUpgradeResult:
    if tool_upgraded or tool_failed:
        _record_upgrade_state(state, tool_upgraded, tool_failed, broken_heal=False)
        return _summarize_upgrade_outcome(tool_upgraded, tool_failed, broken_heal=False)
    return AutoUpgradeResult(default_status, default_detail)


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
    repo_head: str | None = None,
) -> AutoUpgradeResult:
    """Check for outdated components and upgrade automatically once idle (or immediately if broken)."""
    if not local.auto_upgrade:
        return AutoUpgradeResult("skipped", "auto_upgrade disabled in local.toml")

    tool_status, tool_detail = _auto_upgrade_agent_pack_tool(
        local.repo_path, repo_head=repo_head, timeout_s=timeout_s
    )
    tool_upgraded = [f"agent-pack ({tool_detail})"] if tool_status == "upgraded" else []
    tool_failed = [f"agent-pack: {tool_detail}"] if tool_status == "failed" else []

    if not _should_check_now(local, state, force_check):
        return _tool_only_or_default(state, tool_upgraded, tool_failed, "skipped", "upgrade check interval not yet elapsed")

    lock_dir = (config_root / local.slug) if config_root else local.agent_instance_home
    with _nonblocking_lock(lock_dir / "auto-upgrade.lock") as locked:
        if not locked:
            return _tool_only_or_default(state, tool_upgraded, tool_failed, "skipped", "another upgrade is already running")

        fetch = fetcher or _http_get_text
        bytes_fetch = bytes_fetcher or _http_get_bytes
        plat = detect_platform()
        state["last_upgrade_check_at"] = datetime.now(timezone.utc).isoformat()

        skip_editable = tool_status in ("upgraded", "up_to_date", "failed") or _is_uv_tool_venv(
            Path(sys.prefix).resolve()
        )
        outdated_core, teams_outdated, ap_non_editable_outdated = _collect_outdated(
            local,
            timeout_s=timeout_s,
            fetch=fetch,
            skip_agent_pack_editable=skip_editable,
        )
        pending_names = [v.name for v in outdated_core]
        if teams_outdated:
            pending_names.append("teams-workiq-adapter")
        if ap_non_editable_outdated:
            pending_names.append("agent-pack")

        if not pending_names:
            for k in ("pending_upgrade", "pending_upgrade_components", "pending_upgrade_reason"):
                state.pop(k, None)
            return _tool_only_or_default(state, tool_upgraded, tool_failed, "up_to_date", "All components up to date")

        idle_res = (idle_checker or check_instance_idle)(local)
        if not idle_res.idle and not idle_res.broken:
            state["pending_upgrade"] = True
            state["pending_upgrade_components"] = pending_names
            state["pending_upgrade_reason"] = idle_res.reason
            if tool_upgraded or tool_failed:
                _record_upgrade_state(state, tool_upgraded, tool_failed, broken_heal=False)
            return AutoUpgradeResult(
                status="deferred_busy",
                detail=f"Deferred upgrade of {', '.join(pending_names)}: {idle_res.reason}",
                upgraded=tool_upgraded,
                failed=tool_failed,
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

        all_upgraded = [*tool_upgraded, *upgraded]
        all_failed = [*tool_failed, *failed]
        _record_upgrade_state(state, all_upgraded, all_failed, broken_heal=idle_res.broken)
        return _summarize_upgrade_outcome(all_upgraded, all_failed, broken_heal=idle_res.broken)
