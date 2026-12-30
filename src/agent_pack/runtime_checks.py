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
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
from typing import Any, Callable

from . import upgrade as upgrade_mod
from .apply import _global_node_config, enabled_node_dependent_sidecars, resolve_workiq_tokens_file
from .node_runtime import (
    COMPLIANT_NODE_FLOORS as COMPLIANT_NODE_FLOORS,
    _is_absolute_path,
    is_compliant_node_version,
    parse_node_version,
    resolve_trusted_node,
)
from .pack import LocalConfig, RenderedPack
from .platform import default_service_dir, detect_platform
from .upgrade import (
    _dist_version_and_sha,
    _fetch_repo_version_and_sha,
    is_outdated,
)

AGENT_PACK_REPO = "bkrabach/constellation-assistant-packs"
TEAMS_WORKIQ_REPO = "bkrabach/amplifier-acp-teams-workiq"

# Re-export unified Node.js compliance predicate for backwards compatibility.
_is_compliant_node_version = is_compliant_node_version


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


def _extract_flag_value(argv: list[str], flag: str) -> str | None:
    prefix = f"{flag}="
    for i, raw in enumerate(argv):
        tok = str(raw)
        if tok == flag and i + 1 < len(argv):
            return str(argv[i + 1])
        if tok.startswith(prefix):
            return tok[len(prefix):]
    return None


def _has_flag(argv: list[str], flag: str) -> bool:
    prefix = f"{flag}="
    return any(str(raw) == flag or str(raw).startswith(prefix) for raw in argv)


def _check_workiq_tokens_args(
    slug: str,
    service_label: str,
    argv: list[str],
    expected_tokens_file: Path,
) -> dict[str, Any] | None:
    if _has_flag(argv, "--token-file"):
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": False,
            "detail": f"{service_label} still passes --token-file while tokens_file is configured",
            "remedy": f"Run `agent-pack apply --instance {slug}` to regenerate {service_label} with --tokens-file.",
        }
    actual = _extract_flag_value(argv, "--tokens-file")
    if actual != str(expected_tokens_file):
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": False,
            "detail": f"{service_label} does not pass --tokens-file {expected_tokens_file} (found {actual or 'none'})",
            "remedy": f"Run `agent-pack apply --instance {slug}` to regenerate {service_label}.",
        }
    return None


def _parse_systemd_exec_start(unit_path: Path) -> list[str] | None:
    try:
        for line in unit_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("ExecStart="):
                return shlex.split(stripped[len("ExecStart="):])
    except Exception:
        return None
    return None


def _validate_tokens_config_contents(tokens_path: Path) -> str | None:
    """Return an error summary if `tokens_path` is unreadable or invalid TOML/JSON (never echoes secrets)."""
    try:
        raw_text = tokens_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return f"Could not read WorkIQ tokens_file {tokens_path}: {exc}"
    if not raw_text.strip():
        return f"WorkIQ tokens_file is empty: {tokens_path}"
    suffix = tokens_path.suffix.lower()
    data: Any
    if suffix == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            return f"WorkIQ tokens_file is not valid TOML ({tokens_path.name}): {exc}"
    elif suffix == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return f"WorkIQ tokens_file is not valid JSON ({tokens_path.name}): {exc}"
    else:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            try:
                data = tomllib.loads(raw_text)
            except tomllib.TOMLDecodeError as exc:
                return f"WorkIQ tokens_file must be valid TOML or JSON ({tokens_path.name}): {exc}"
    tokens_node = data.get("tokens") if isinstance(data, dict) and "tokens" in data else data
    if not isinstance(tokens_node, (dict, list)) or not tokens_node:
        return f"WorkIQ tokens_file must define a non-empty 'tokens' table or list ({tokens_path.name})"
    return None


def check_workiq_tokens_file(
    local: LocalConfig,
    *,
    platform_override: str | None = None,
) -> dict[str, Any] | None:
    """Validate optional `[integrations.workiq_config].tokens_file` existence, mode, and syntax."""
    if not local.integration_enabled("workiq"):
        return None
    ucfg = local.integration_config("workiq")
    if "tokens_file" not in ucfg or ucfg["tokens_file"] is None:
        return None
    plat = detect_platform(platform_override)
    try:
        tokens_path = resolve_workiq_tokens_file(ucfg, plat)
    except ValueError as exc:
        return {
            "name": "workiq_tokens_file",
            "ok": False,
            "optional": False,
            "detail": str(exc),
            "remedy": (
                "Set [integrations.workiq_config].tokens_file in local.toml to an absolute path "
                f"(or remove it to use the default single token file), then run `agent-pack apply --instance {local.slug}`."
            ),
        }
    assert tokens_path is not None
    if tokens_path.is_dir():
        return {
            "name": "workiq_tokens_file",
            "ok": False,
            "optional": False,
            "detail": f"Configured WorkIQ tokens_file is a directory, not a file: {tokens_path}",
            "remedy": "Point [integrations.workiq_config].tokens_file in local.toml at a TOML/JSON token config file.",
        }
    if not tokens_path.is_file():
        return {
            "name": "workiq_tokens_file",
            "ok": False,
            "optional": False,
            "detail": f"Configured WorkIQ tokens_file does not exist: {tokens_path}",
            "remedy": f"Create {tokens_path} (mode 0600) or update [integrations.workiq_config].tokens_file in local.toml.",
        }
    mode: int | None = None
    if os.name == "posix" and plat != "windows":
        try:
            mode = stat.S_IMODE(tokens_path.stat().st_mode)
        except OSError as exc:
            return {
                "name": "workiq_tokens_file",
                "ok": False,
                "optional": False,
                "detail": f"Could not stat WorkIQ tokens_file {tokens_path}: {exc}",
                "remedy": f"Check permissions on {tokens_path} and re-run `agent-pack verify --instance {local.slug}`.",
            }
        if mode & 0o077:
            return {
                "name": "workiq_tokens_file",
                "ok": False,
                "optional": False,
                "detail": f"WorkIQ tokens_file {tokens_path} has overly permissive mode {mode:04o} (expected 0600)",
                "remedy": f'Restrict permissions with `chmod 600 "{tokens_path}"`.',
            }
    content_err = _validate_tokens_config_contents(tokens_path)
    if content_err is not None:
        return {
            "name": "workiq_tokens_file",
            "ok": False,
            "optional": False,
            "detail": content_err,
            "remedy": f"Fix the TOML/JSON token definitions in {tokens_path} (mode 0600).",
        }
    detail = f"{tokens_path} (valid, mode {mode:04o})" if mode is not None else f"{tokens_path} (valid)"
    return {
        "name": "workiq_tokens_file",
        "ok": True,
        "optional": False,
        "detail": detail,
    }


def _check_macos_workiq_plist(
    slug: str,
    managed_plist: Path,
    *,
    expected_tokens_file: Path | None = None,
) -> dict[str, Any]:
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
    if expected_tokens_file is not None:
        tok_err = _check_workiq_tokens_args(slug, managed_plist.name, argv, expected_tokens_file)
        if tok_err is not None:
            return tok_err
        return {
            "name": "workiq_service",
            "ok": True,
            "optional": True,
            "detail": f"managed native binary ({cmd_path.name}, --tokens-file)",
        }
    return {
        "name": "workiq_service",
        "ok": True,
        "optional": True,
        "detail": f"managed native binary ({cmd_path.name})",
    }


def _check_linux_workiq_unit(
    slug: str,
    unit_path: Path,
    expected_tokens_file: Path,
) -> dict[str, Any]:
    argv = _parse_systemd_exec_start(unit_path)
    if argv is None:
        return {
            "name": "workiq_service",
            "ok": False,
            "optional": False,
            "detail": f"Could not parse ExecStart in {unit_path.name}",
            "remedy": f"Run `agent-pack apply --instance {slug}` to regenerate {unit_path.name}.",
        }
    tok_err = _check_workiq_tokens_args(slug, unit_path.name, argv, expected_tokens_file)
    if tok_err is not None:
        return tok_err
    return {
        "name": "workiq_service",
        "ok": True,
        "optional": True,
        "detail": "managed by agent-pack (--tokens-file)",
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
    wiq_cfg = local.integration_config("workiq")
    managed = bool(wiq_cfg.get("manage_service"))
    svc_dir = service_dir or default_service_dir(plat)
    expected_tokens_file: Path | None = None
    try:
        expected_tokens_file = resolve_workiq_tokens_file(wiq_cfg, plat)
    except ValueError:
        expected_tokens_file = None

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
        return _check_macos_workiq_plist(
            local.slug,
            svc_dir / f"io.constellation.{local.slug}-workiq-mcp-bridge.plist",
            expected_tokens_file=expected_tokens_file,
        )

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
    if plat == "linux" and expected_tokens_file is not None:
        unit_path = svc_dir / f"agent-pack-{local.slug}-workiq-mcp.service"
        if unit_path.is_file():
            return _check_linux_workiq_unit(local.slug, unit_path, expected_tokens_file)
    return {
        "name": "workiq_service",
        "ok": True,
        "optional": True,
        "detail": "managed by agent-pack",
    }


def _effective_node_bins_for_sidecars(
    local: LocalConfig,
    rendered: RenderedPack,
    node_sids: list[str],
) -> tuple[list[tuple[str, str]], bool]:
    """Return ``(configured_entries, needs_host_node)`` scoped strictly to effective sidecars.

    An unused global ``[tools].node_bin`` is excluded when every enabled Node-dependent
    sidecar supplies its own per-integration ``node_bin`` override.
    """
    entries: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    needs_host = False
    global_path, global_key = _global_node_config(local)

    def _add(label: str, path_str: str) -> None:
        key = (label, path_str)
        if key not in seen:
            seen.add(key)
            entries.append(key)

    for sid in node_sids:
        ucfg = rendered.sidecars[sid].get("user_config") or {}
        raw_override = str(ucfg.get("node_bin") or "").strip()
        if raw_override:
            _add(f"[integrations.{sid}_config].node_bin", str(Path(raw_override).expanduser()))
        elif global_path:
            _add(global_key, global_path)
        else:
            needs_host = True
    return entries, needs_host


def _probe_configured_node(
    label: str,
    path_str: str,
    *,
    windows: bool,
    timeout_s: float,
) -> tuple[bool, str]:
    node_path = Path(path_str).expanduser()
    if not _is_absolute_path(node_path, windows=windows):
        return False, f"Configured {label} ({path_str}) must be an absolute path"
    if not node_path.is_file():
        return False, f"Configured {label} does not exist: {path_str}"
    try:
        proc = subprocess.run(
            [str(node_path), "--version"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=min(timeout_s, 5.0),
        )
    except Exception as exc:
        return False, f"Failed running {label}={path_str} --version ({exc})"
    raw_stdout = proc.stdout
    raw_stderr = proc.stderr
    stdout_text = (
        raw_stdout.decode("utf-8", errors="replace")
        if isinstance(raw_stdout, bytes)
        else str(raw_stdout or "")
    )
    stderr_text = (
        raw_stderr.decode("utf-8", errors="replace")
        if isinstance(raw_stderr, bytes)
        else str(raw_stderr or "")
    )
    raw_ver = (stdout_text or stderr_text).strip()
    parsed = parse_node_version(raw_ver)
    if proc.returncode != 0 or parsed is None:
        return (
            False,
            f"Could not determine Node version from {label}={path_str} ({raw_ver[:80] or 'exit ' + str(proc.returncode)})",
        )
    ok, reason = is_compliant_node_version(parsed)
    ver_str = ".".join(str(p) for p in parsed[:3])
    if not ok:
        return False, f"Node v{ver_str} ({label}={path_str}) is {reason}"
    return True, f"Node v{ver_str} ({label}={path_str})"


def check_node_runtime(
    local: LocalConfig,
    rendered: RenderedPack,
    *,
    timeout_s: float = 5.0,
    platform_override: str | None = None,
) -> dict[str, Any] | None:
    """Verify effective Node.js runtime(s) for enabled Node-dependent sidecars exist and meet floors."""
    plat = detect_platform(platform_override)
    node_sids = enabled_node_dependent_sidecars(local, rendered, platform=plat)
    if not node_sids:
        return None

    entries, needs_host = _effective_node_bins_for_sidecars(local, rendered, node_sids)
    remedy = (
        "Install/upgrade a compliant Node.js 22+ LTS runtime (22.23.4+, 24.24.0+, or 26.15.1+, "
        "e.g. `brew upgrade node`), update or remove any stale node_bin in local.toml, "
        f"and run `agent-pack apply --instance {local.slug}`."
    )

    failures: list[str] = []
    successes: list[str] = []
    windows = plat == "windows"
    for label, path_str in entries:
        ok, detail = _probe_configured_node(label, path_str, windows=windows, timeout_s=timeout_s)
        (successes if ok else failures).append(detail)

    if needs_host:
        host_node = resolve_trusted_node(platform=plat, timeout_s=min(timeout_s, 5.0))
        if host_node is not None:
            successes.append(f"Node {host_node.version_str} ({host_node.path})")
        else:
            which_node = shutil.which("node")
            if which_node:
                ok, detail = _probe_configured_node("PATH node", which_node, windows=windows, timeout_s=timeout_s)
                (successes if ok else failures).append(detail)
            else:
                failures.append("No compliant `node` executable found on host for enabled Node MCP sidecars")

    if failures:
        return {
            "name": "node_runtime",
            "ok": False,
            "optional": True,
            "detail": "; ".join(failures),
            "remedy": remedy,
        }
    return {
        "name": "node_runtime",
        "ok": True,
        "optional": True,
        "detail": "; ".join(successes),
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
