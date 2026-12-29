"""Additional runtime & upgrade-gap checks for `agent-pack verify`.

Catches common drift on existing installations:
- Unmanaged or Node-wrapped WorkIQ bridge services (instead of managed native binary)
- Missing or below-floor Node.js runtimes configured via `[tools] node_bin`
- Outdated or non-editable `agent-pack` installations
- Outdated or auth-blocked Teams WorkIQ adapter installations (when present)
"""
from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
from typing import Any, Callable

from . import upgrade as upgrade_mod
from .pack import LocalConfig, RenderedPack
from .platform import default_service_dir, detect_platform
from .upgrade import (
    _dist_version_and_sha,
    _fetch_repo_version_and_sha,
    is_outdated,
    parse_semver,
)

AGENT_PACK_REPO = "bkrabach/constellation-assistant-packs"
TEAMS_WORKIQ_REPO = "bkrabach/amplifier-acp-teams-workiq"

# Minimum compliant Node.js patch versions by supported even major line.
COMPLIANT_NODE_FLOORS: dict[int, tuple[int, int, int]] = {
    22: (22, 23, 4),
    24: (24, 24, 0),
    26: (26, 15, 1),
}


def _extract_command_and_args(argv: list[str]) -> tuple[str | None, list[str]]:
    cmd: str | None = None
    args: list[str] = []
    i = 0
    while i < len(argv):
        tok = str(argv[i])
        if tok == "--command" and i + 1 < len(argv):
            cmd = str(argv[i + 1])
            i += 2
            continue
        if tok == "--arg" and i + 1 < len(argv):
            args.append(str(argv[i + 1]))
            i += 2
            continue
        i += 1
    return cmd, args


def _check_macos_workiq_plist(slug: str, managed_plist: Path) -> dict[str, Any]:
    if not managed_plist.is_file():
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": True,
            "detail": f"Managed WorkIQ LaunchAgent missing: {managed_plist.name}",
            "remedy": f"Run `agent-pack apply --instance {slug}` to generate and load {managed_plist.name}.",
        }
    try:
        argv = [str(x) for x in (plistlib.loads(managed_plist.read_bytes()).get("ProgramArguments") or [])]
    except Exception as exc:
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": True,
            "detail": f"Could not parse {managed_plist.name}: {exc}",
            "remedy": f"Run `agent-pack apply --instance {slug}` to regenerate {managed_plist.name}.",
        }
    cmd, args = _extract_command_and_args(argv)
    if not cmd:
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": True,
            "detail": f"{managed_plist.name} has no upstream `--command`",
            "remedy": f"Run `agent-pack apply --instance {slug}` to regenerate {managed_plist.name}.",
        }
    cmd_path = Path(cmd).expanduser()
    if not cmd_path.is_file():
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": False,
            "detail": f"WorkIQ upstream command does not exist: {cmd}",
            "remedy": f"Run `agent-pack apply --instance {slug}` to point WorkIQ at the native binary.",
        }
    if cmd_path.name.lower() in ("node", "node.exe") or any(a.endswith("workiq.js") for a in args):
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": True,
            "detail": (
                f"WorkIQ bridge launches through Node wrapper ({cmd}) instead of the native WorkIQ binary "
                "(vulnerable to Node compliance sweeps)"
            ),
            "remedy": f"Run `agent-pack apply --instance {slug}` to switch WorkIQ to its native binary.",
        }
    return {
        "name": "workiq_service",
        "ok": True,
        "optional": True,
        "detail": f"managed native binary ({cmd_path.name})",
    }


def check_workiq_service(
    local: LocalConfig,
    *,
    service_dir: Path | None = None,
    platform_override: str | None = None,
) -> dict[str, Any] | None:
    """Inspect WorkIQ service management and native-binary wiring."""
    if not local.integration_enabled("workiq"):
        return None
    plat = detect_platform(platform_override)
    managed = bool(local.integration_config("workiq").get("manage_service"))
    svc_dir = service_dir or default_service_dir(plat)

    if plat == "macos":
        legacy_plist = svc_dir / "io.constellation.workiq-mcp-bridge.plist"
        if not managed:
            if legacy_plist.is_file():
                return {
                    "name": "workiq_service",
                    "ok": False,
                    "optional": True,
                    "detail": (
                        "Legacy unmanaged WorkIQ LaunchAgent (io.constellation.workiq-mcp-bridge.plist) "
                        "is active; agent-pack will not auto-migrate it to the native WorkIQ binary"
                    ),
                    "remedy": (
                        "Set `[integrations.workiq_config] manage_service = true` in local.toml, "
                        "unload/remove ~/Library/LaunchAgents/io.constellation.workiq-mcp-bridge.plist, "
                        f"and run `agent-pack apply --instance {local.slug}`."
                    ),
                }
            return {
                "name": "workiq_service",
                "ok": False,
                "optional": True,
                "detail": "WorkIQ service is not managed by agent-pack (`manage_service` is not enabled)",
                "remedy": (
                    "Set `[integrations.workiq_config] manage_service = true` in local.toml "
                    f"and run `agent-pack apply --instance {local.slug}` so WorkIQ runs via its native binary."
                ),
            }
        return _check_macos_workiq_plist(local.slug, svc_dir / f"io.constellation.{local.slug}-workiq-mcp-bridge.plist")

    if not managed:
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": True,
            "detail": "WorkIQ service is not managed by agent-pack (`manage_service` is not enabled)",
            "remedy": (
                "Set `[integrations.workiq_config] manage_service = true` in local.toml "
                f"and run `agent-pack apply --instance {local.slug}`."
            ),
        }
    return {
        "name": "workiq_service",
        "ok": True,
        "optional": True,
        "detail": "managed by agent-pack",
    }


def _is_compliant_node_version(ver: tuple[int, ...]) -> tuple[bool, str]:
    if len(ver) < 3:
        return False, "unrecognized version format"
    major, minor, patch = ver[0], ver[1], ver[2]
    if major in COMPLIANT_NODE_FLOORS:
        floor = COMPLIANT_NODE_FLOORS[major]
        if (major, minor, patch) >= floor:
            return True, ""
        return False, f"below v{floor[0]}.{floor[1]}.{floor[2]} floor for Node {major}.x"
    if major >= 28 and major % 2 == 0:
        return True, ""
    if major < 22:
        return False, "EOL major (< 22)"
    return False, f"non-LTS odd major ({major}.x)"


def check_node_runtime(
    local: LocalConfig,
    rendered: RenderedPack,
    *,
    timeout_s: float = 5.0,
) -> dict[str, Any] | None:
    """Verify configured `node_bin` (or PATH `node` when Node sidecars are enabled) exists and meets floor."""
    uses_node_sidecar = any(sid in rendered.sidecars for sid in ("ado", "azure_readonly"))
    if not local.node_bin and not uses_node_sidecar:
        return None

    node_bin = local.node_bin or shutil.which("node")
    remedy = (
        "Install/upgrade a compliant Node runtime (22.23.4+, 24.24.0+, or 26.15.1+, e.g. `brew upgrade node`), "
        f"set `[tools] node_bin` in local.toml, and run `agent-pack apply --instance {local.slug}`."
    )
    if not node_bin:
        return {
            "name": "node_runtime",
            "ok": False,
            "optional": True,
            "detail": "No `node` executable found on PATH for enabled Node MCP sidecars",
            "remedy": remedy,
        }
    node_path = Path(node_bin).expanduser()
    if not node_path.is_file():
        return {
            "name": "node_runtime",
            "ok": False,
            "optional": True,
            "detail": f"Configured [tools] node_bin does not exist: {node_bin}",
            "remedy": remedy,
        }
    try:
        proc = subprocess.run(
            [str(node_path), "--version"],
            capture_output=True,
            text=True,
            timeout=min(timeout_s, 5.0),
        )
    except Exception as exc:
        return {
            "name": "node_runtime",
            "ok": False,
            "optional": True,
            "detail": f"Failed running {node_bin} --version ({exc})",
            "remedy": remedy,
        }
    raw_ver = (proc.stdout or proc.stderr).strip()
    parsed = parse_semver(raw_ver)
    if proc.returncode != 0 or parsed is None:
        return {
            "name": "node_runtime",
            "ok": False,
            "optional": True,
            "detail": f"Could not determine Node version from {node_bin} ({raw_ver[:80] or 'exit ' + str(proc.returncode)})",
            "remedy": remedy,
        }
    ok, reason = _is_compliant_node_version(parsed)
    ver_str = ".".join(str(p) for p in parsed[:3])
    if not ok:
        return {
            "name": "node_runtime",
            "ok": False,
            "optional": True,
            "detail": f"Node v{ver_str} ({node_bin}) is {reason}",
            "remedy": remedy,
        }
    return {
        "name": "node_runtime",
        "ok": True,
        "optional": True,
        "detail": f"Node v{ver_str} ({node_bin})",
    }


def _git_head_short(repo: Path, timeout_s: float = 5.0) -> str | None:
    if not (repo / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--short=7", "HEAD"],
            capture_output=True,
            text=True,
            timeout=min(timeout_s, 5.0),
        )
        return proc.stdout.strip() or None if proc.returncode == 0 else None
    except Exception:
        return None


def _repo_pyproject_version(repo_root: Path) -> str | None:
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        return None
    try:
        text = pyproject.read_text(encoding="utf-8")
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("version") and "=" in s:
                val = s.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    return val
    except OSError:
        pass
    return None


def check_agent_pack_install(
    local: LocalConfig,
    *,
    timeout_s: float = 8.0,
    fetcher: Callable[[str, float], str] | None = None,
    module_file: Path | None = None,
) -> dict[str, Any]:
    """Check whether the running `agent-pack` CLI is editable-synced and up to date with upstream."""
    fetch = fetcher or upgrade_mod._http_get_text
    mod_path = (module_file or Path(__file__)).resolve()
    repo_root = local.repo_path.resolve()
    is_editable = mod_path.is_relative_to(repo_root)

    try:
        installed_ver: str | None = importlib_metadata.version("constellation-agent-pack")
    except Exception:
        installed_ver = None
    if is_editable:
        installed_ver = _repo_pyproject_version(repo_root) or installed_ver

    local_sha = _git_head_short(repo_root, timeout_s)
    lat_ver, lat_sha = _fetch_repo_version_and_sha(AGENT_PACK_REPO, timeout_s, fetch)

    if not is_editable:
        drifted = False
        repo_verify = repo_root / "src" / "agent_pack" / "verify.py"
        installed_verify = mod_path.parent / "verify.py"
        if repo_verify.is_file() and installed_verify.is_file():
            try:
                drifted = repo_verify.read_bytes() != installed_verify.read_bytes()
            except OSError:
                pass
        semver_outdated = bool(is_outdated(installed_ver, lat_ver))
        if drifted or semver_outdated:
            ver_desc = f"{installed_ver or 'unknown'} -> {lat_ver or 'latest'}" if semver_outdated else (installed_ver or "unknown")
            return {
                "name": "version:agent-pack",
                "ok": False,
                "optional": True,
                "detail": (
                    f"{ver_desc} (non-editable install is behind {repo_root.name}/upstream; "
                    "`agent-pack sync` does not update non-editable CLI code)"
                ),
                "remedy": (
                    f"Reinstall editable so `agent-pack sync` keeps CLI code current: "
                    f"`uv pip install --python \"{sys.executable}\" -e \"{repo_root}\"` "
                    f"(or `uv tool install --force -e \"{repo_root}\"`)."
                ),
            }
        return {
            "name": "version:agent-pack",
            "ok": True,
            "optional": True,
            "detail": f"{installed_ver or 'unknown'} (non-editable; up to date)",
        }

    outdated = is_outdated(installed_ver, lat_ver, local_sha, lat_sha)
    inst_s = f"{installed_ver or '?'} ({local_sha})" if local_sha else (installed_ver or "?")
    lat_s = f"{lat_ver or '?'} ({lat_sha})" if lat_sha else (lat_ver or "unknown")
    if outdated:
        return {
            "name": "version:agent-pack",
            "ok": False,
            "optional": True,
            "detail": f"{inst_s} -> {lat_s} available (editable)",
            "remedy": f"Run `agent-pack sync --instance {local.slug}` to pull the latest pack and CLI updates.",
        }
    return {
        "name": "version:agent-pack",
        "ok": True,
        "optional": True,
        "detail": f"{inst_s} (editable, up to date)",
    }


def _discover_teams_workiq_python(
    platform: str,
    service_dir: Path | None = None,
    state_dir: Path | None = None,
) -> tuple[Path | None, Path | None]:
    """Return `(python_bin, state_dir)` if `amplifier-acp-teams-workiq` is installed locally."""
    home = Path.home()
    resolved_state = state_dir or (
        home / "Library" / "Application Support" / "AmplifierTeamsWorkIQ"
        if platform == "macos"
        else home / ".local" / "share" / "amplifier-acp-teams-workiq"
    )
    svc_dir = service_dir or default_service_dir(platform)

    py_bin: Path | None = None
    if platform == "macos":
        plist_path = svc_dir / "io.constellation.teams-workiq-adapter.plist"
        if plist_path.is_file():
            try:
                argv = plistlib.loads(plist_path.read_bytes()).get("ProgramArguments") or []
                if argv and Path(str(argv[0])).is_file():
                    py_bin = Path(str(argv[0]))
            except Exception:
                pass
    if py_bin is None:
        venv_py = resolved_state / "venv" / ("Scripts/python.exe" if platform == "windows" else "bin/python")
        if venv_py.is_file():
            py_bin = venv_py
    if py_bin is None and not (resolved_state / "config.json").is_file():
        return None, None
    return py_bin, resolved_state


def check_teams_workiq_adapter(
    local: LocalConfig,
    *,
    timeout_s: float = 8.0,
    fetcher: Callable[[str, float], str] | None = None,
    service_dir: Path | None = None,
    state_dir: Path | None = None,
    platform_override: str | None = None,
) -> dict[str, Any] | None:
    """When Teams WorkIQ adapter is installed, report auth-blocked state or outdated version."""
    if not local.integration_enabled("workiq"):
        return None
    plat = detect_platform(platform_override)
    py_bin, resolved_state = _discover_teams_workiq_python(plat, service_dir=service_dir, state_dir=state_dir)
    if resolved_state is None:
        return None

    auth_status_file = resolved_state / "workiq-auth-status.json"
    if auth_status_file.is_file():
        try:
            doc = json.loads(auth_status_file.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("auth_required"):
                remedy = str(doc.get("remedy") or "Run `workiq auth login` in your work browser profile.")
                return {
                    "name": "version:teams-workiq-adapter",
                    "ok": False,
                    "optional": True,
                    "detail": f"WorkIQ re-authentication required ({str(doc.get('error') or 'auth_required')[:160]})",
                    "remedy": remedy,
                }
        except Exception:
            pass

    if py_bin is None:
        return None

    fetch = fetcher or upgrade_mod._http_get_text
    inst_ver, inst_sha = _dist_version_and_sha(py_bin, "amplifier-acp-teams-workiq", timeout_s)
    if not inst_ver:
        return None
    lat_ver, lat_sha = _fetch_repo_version_and_sha(TEAMS_WORKIQ_REPO, timeout_s, fetch)
    outdated = is_outdated(inst_ver, lat_ver, inst_sha, lat_sha)
    inst_s = f"{inst_ver} ({inst_sha})" if inst_sha else inst_ver
    lat_s = f"{lat_ver} ({lat_sha})" if lat_sha else (lat_ver or "unknown")
    if outdated:
        return {
            "name": "version:teams-workiq-adapter",
            "ok": False,
            "optional": True,
            "detail": f"{inst_s} -> {lat_s} available",
            "remedy": (
                f"Upgrade Teams WorkIQ adapter: `uv pip install --python \"{py_bin}\" --reinstall "
                f"git+https://github.com/{TEAMS_WORKIQ_REPO}` and reload `io.constellation.teams-workiq-adapter`."
            ),
        }
    return {
        "name": "version:teams-workiq-adapter",
        "ok": True,
        "optional": True,
        "detail": f"{inst_s} (up to date)",
    }
