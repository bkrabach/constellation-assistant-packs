"""OS-native path and background scheduler helpers for macOS, Linux/WSL, and Windows."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys


def detect_platform(override: str | None = None) -> str:
    """Return canonical platform name: 'macos', 'linux', or 'windows'."""
    if override:
        norm = override.strip().lower()
        if norm in ("macos", "darwin", "osx"):
            return "macos"
        if norm in ("linux", "ubuntu", "wsl"):
            return "linux"
        if norm in ("windows", "win32", "win"):
            return "windows"
        raise ValueError(f"Unsupported platform override: {override}")
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("win"):
        return "windows"
    return "linux"


def is_wsl() -> bool:
    """Return True when running inside Windows Subsystem for Linux."""
    if sys.platform != "linux":
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False


def _xdg_dir(env_var: str, fallback: Path) -> Path:
    val = os.environ.get(env_var, "").strip()
    return Path(val).expanduser() if val else fallback


def _win_local_appdata(home: Path) -> Path:
    val = os.environ.get("LOCALAPPDATA", "").strip()
    return Path(val) if val else (home / "AppData" / "Local")


def _win_roaming_appdata(home: Path) -> Path:
    val = os.environ.get("APPDATA", "").strip()
    return Path(val) if val else (home / "AppData" / "Roaming")


def default_config_root(platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "windows":
        return _win_roaming_appdata(h) / "agent-pack"
    return _xdg_dir("XDG_CONFIG_HOME", h / ".config") / "agent-pack"


def default_packs_repo_dir(platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "windows":
        return _win_local_appdata(h) / "constellation-packs"
    return _xdg_dir("XDG_DATA_HOME", h / ".local" / "share") / "constellation-packs"


def default_agent_instance_home(slug: str, platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "macos":
        return h / "Library" / "Application Support" / "AgentInstance" / slug
    if plat == "windows":
        return _win_local_appdata(h) / "AgentInstance" / slug
    return _xdg_dir("XDG_DATA_HOME", h / ".local" / "share") / "agent-instance" / slug


def default_vigil_home(slug: str, platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "windows":
        return _win_local_appdata(h) / "vigil" / slug
    return _xdg_dir("XDG_DATA_HOME", h / ".local" / "share") / "vigil" / slug


def default_slack_home(slug: str, platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "macos":
        return h / "Library" / "Application Support" / "acp-slack-adapter" / slug
    if plat == "windows":
        return _win_local_appdata(h) / "acp-slack-adapter" / slug
    return _xdg_dir("XDG_DATA_HOME", h / ".local" / "share") / "acp-slack-adapter" / slug


def default_reach_link_file(slug: str, platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "macos":
        return h / "Library" / "Application Support" / "Reach" / f"{slug}-browser-link.json"
    if plat == "windows":
        return _win_local_appdata(h) / "Reach" / f"{slug}-browser-link.json"
    return _xdg_dir("XDG_CONFIG_HOME", h / ".config") / "reach" / f"{slug}-browser-link.json"


def default_reach_bin(platform: str | None = None, home: Path | None = None) -> str | None:
    """Locate an installed ``amplifier-reach`` executable on this host, or return None."""
    plat = detect_platform(platform)
    h = home or Path.home()
    candidates: list[Path] = []
    if home is None:
        found = shutil.which("amplifier-reach")
        if found:
            candidates.append(Path(found))
    if plat == "macos":
        candidates.extend([
            h / "Applications" / "Amplifier Reach.app" / "Contents" / "Resources" / "runner" / "amplifier-reach",
            Path("/Applications/Amplifier Reach.app/Contents/Resources/runner/amplifier-reach"),
            h / ".local" / "bin" / "amplifier-reach",
        ])
    elif plat == "windows":
        candidates.extend([
            _win_local_appdata(h) / "Amplifier Reach" / "amplifier-reach.exe",
            _win_local_appdata(h) / "Programs" / "Amplifier Reach" / "amplifier-reach.exe",
        ])
    else:
        candidates.extend([
            _xdg_dir("XDG_DATA_HOME", h / ".local" / "share") / "amplifier-reach" / "amplifier-reach" / "amplifier-reach",
            h / ".local" / "bin" / "amplifier-reach",
        ])
    for cand in candidates:
        if cand.is_file() and (plat == "windows" or os.access(cand, os.X_OK)):
            return str(cand)
    return None


def default_workiq_bridge_bin(platform: str | None = None, home: Path | None = None) -> str:
    found = shutil.which("workiq-mcp-bridge")
    if found:
        return found
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "macos":
        return str(h / "Library" / "Application Support" / "WorkIQBridge" / "venv" / "bin" / "workiq-mcp-bridge")
    if plat == "windows":
        return str(_win_local_appdata(h) / "WorkIQBridge" / "venv" / "Scripts" / "workiq-mcp-bridge.exe")
    return str(_xdg_dir("XDG_DATA_HOME", h / ".local" / "share") / "workiq-bridge" / "venv" / "bin" / "workiq-mcp-bridge")


def default_service_dir(platform: str | None = None, home: Path | None = None) -> Path:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "macos":
        return h / "Library" / "LaunchAgents"
    if plat == "windows":
        return _win_roaming_appdata(h) / "agent-pack" / "tasks"
    return _xdg_dir("XDG_CONFIG_HOME", h / ".config") / "systemd" / "user"


def default_env_path(platform: str | None = None, home: Path | None = None) -> str:
    plat = detect_platform(platform)
    h = home or Path.home()
    if plat == "macos":
        return f"{h}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    if plat == "windows":
        return os.environ.get("PATH", "")
    return f"{h}/.local/bin:/usr/local/bin:/usr/bin:/bin"
