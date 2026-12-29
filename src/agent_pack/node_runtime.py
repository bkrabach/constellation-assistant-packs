"""Stdlib-only trusted Node.js runtime discovery and validation.

Resolves a compliant (>= Node 22 LTS) Node.js executable from trusted fixed OS
and package-manager roots without trusting PATH, CWD, or temporary directories.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from .platform import detect_platform

MIN_NODE_MAJOR = 22
NODE_VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
NODE_PROBE_TIMEOUT_SECONDS = 5.0
NODE_PROBE_EXPR = "JSON.stringify({v:process.version,e:process.execPath})"
WINDOWS_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

StatFn = Callable[[Path], os.stat_result]
AccessFn = Callable[[Path, int], bool]
UidFn = Callable[[], int]
WhichFn = Callable[[str], str | None]
RunFn = Callable[..., subprocess.CompletedProcess[str]]
ResolveFn = Callable[[Path], Path]


@dataclass(frozen=True)
class ResolvedNode:
    """A verified, trusted Node.js executable suitable for service definitions."""

    path: Path
    exec_path: Path
    version: tuple[int, int, int]
    version_str: str
    source: str = "trusted_host"


def parse_node_version(raw: str) -> tuple[int, int, int] | None:
    """Parse strict ``vMAJOR.MINOR.PATCH`` version strings; reject anything else."""
    if not isinstance(raw, str):
        return None
    match = NODE_VERSION_RE.fullmatch(raw)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _dedupe_paths(paths: Sequence[Path], *, windows: bool) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for p in paths:
        key = str(p).lower() if windows else str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _is_absolute_path(path: Path, *, windows: bool) -> bool:
    if windows:
        return PureWindowsPath(str(path)).is_absolute() or path.is_absolute()
    return path.is_absolute()


def _windows_norm_parts(path: Path) -> tuple[str, ...]:
    raw = str(path).replace("/", "\\")
    return tuple(p.lower() for p in PureWindowsPath(raw).parts if p)


def _path_is_within(child: Path, parent: Path, *, windows: bool) -> bool:
    if windows:
        c_parts = _windows_norm_parts(child)
        p_parts = _windows_norm_parts(parent)
        return bool(p_parts) and len(c_parts) >= len(p_parts) and c_parts[: len(p_parts)] == p_parts
    try:
        return child.is_relative_to(parent)
    except ValueError:
        return False


def _is_filesystem_root(path: Path, *, windows: bool) -> bool:
    if windows:
        return len(_windows_norm_parts(path)) <= 1
    return path.parent == path


def _default_trusted_group_gids() -> frozenset[int]:
    gids = {0}
    try:
        import grp  # POSIX only

        for name in ("root", "wheel", "admin"):
            try:
                gids.add(int(grp.getgrnam(name).gr_gid))
            except KeyError:
                continue
    except ImportError:
        pass
    return frozenset(gids)


def _default_temp_dirs(platform: str, env: Mapping[str, str]) -> list[Path]:
    raw: list[str] = []
    try:
        if td := tempfile.gettempdir():
            raw.append(td)
    except OSError:
        pass
    raw.extend(val for k in ("TMPDIR", "TEMP", "TMP") if (val := str(env.get(k) or "").strip()))
    if platform != "windows":
        raw.extend(("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"))
    paths: list[Path] = []
    for item in raw:
        p = Path(item)
        paths.append(p)
        if platform != "windows":
            try:
                paths.append(p.resolve(strict=False))
            except OSError:
                pass
    return _dedupe_paths(paths, windows=(platform == "windows"))


def _env_get_ci(env: Mapping[str, str], key: str) -> str:
    """Case-insensitive environment lookup (safe across Windows and POSIX test dicts)."""
    if key in env:
        return str(env.get(key) or "").strip()
    target = key.lower()
    for k, v in env.items():
        if k.lower() == target:
            return str(v or "").strip()
    return ""


def default_trusted_roots(
    platform: str | None = None,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Path]:
    """Return fixed OS, package-manager, and user version-manager roots for ``platform``."""
    plat = detect_platform(platform)
    h = home if home is not None else Path.home()
    e = env if env is not None else os.environ
    if plat == "macos":
        roots = [
            Path("/opt/homebrew"), Path("/usr/local"), Path("/opt/local"), Path("/usr/bin"),
            h / ".nvm", h / ".fnm", h / "Library" / "Application Support" / "fnm",
            h / ".volta", h / ".asdf", h / ".local" / "share" / "mise", h / ".mise", h / ".local" / "bin",
        ]
    elif plat == "linux":
        roots = [
            Path("/usr/bin"), Path("/usr/local"), Path("/opt/node"), Path("/opt/nodejs"),
            Path("/snap/node"), Path("/home/linuxbrew/.linuxbrew"),
            h / ".nvm", h / ".fnm", h / ".local" / "share" / "fnm",
            h / ".volta", h / ".asdf", h / ".local" / "share" / "mise", h / ".mise", h / ".local" / "bin",
        ]
    else:
        roots = [
            Path(val)
            for k in ("ProgramFiles", "ProgramFiles(x86)")
            if (val := _env_get_ci(e, k))
        ]
        user_profile = _env_get_ci(e, "UserProfile")
        roots.append(Path(user_profile) if user_profile else h)
    return _dedupe_paths(roots, windows=(plat == "windows"))


def is_executable_file(
    path: Path,
    *,
    platform: str | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
) -> bool:
    """Return True if ``path`` exists, is a regular file, and is executable."""
    plat = detect_platform(platform)
    try:
        st = stat_fn(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if plat == "windows":
        return path.suffix.lower() in (".exe", ".cmd", ".bat")
    if (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)) == 0:
        return False
    return bool(access_fn(path, os.X_OK))


def is_valid_configured_node_bin(
    path_str: str | Path | None,
    *,
    platform: str | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
) -> bool:
    """Return True if a configured ``node_bin`` is an absolute, existing, executable file."""
    raw = str(path_str or "").strip()
    if not raw:
        return False
    plat = detect_platform(platform)
    candidate = Path(raw).expanduser()
    if not _is_absolute_path(candidate, windows=(plat == "windows")):
        return False
    return is_executable_file(candidate, platform=plat, stat_fn=stat_fn, access_fn=access_fn)


def _is_in_disallowed_location(
    path: Path, *, windows: bool, temp_dirs: Sequence[Path], cwd: Path | None, home: Path
) -> bool:
    if any(_path_is_within(path, td, windows=windows) for td in temp_dirs):
        return True
    if cwd is None or _is_filesystem_root(cwd, windows=windows):
        return False
    same_as_home = _windows_norm_parts(cwd) == _windows_norm_parts(home) if windows else cwd == home
    if not same_as_home:
        return _path_is_within(path, cwd, windows=windows)
    parent = Path(str(PureWindowsPath(str(path)).parent)) if windows else path.parent
    return _windows_norm_parts(parent) == _windows_norm_parts(cwd) if windows else parent == cwd


def _matches_trusted_roots(
    path: Path, roots: Sequence[Path], *, windows: bool, resolve_fn: ResolveFn | None = None
) -> bool:
    for root in roots:
        if _path_is_within(path, root, windows=windows):
            return True
        if not windows:
            try:
                resolved_root = resolve_fn(root) if resolve_fn is not None else root.resolve(strict=False)
            except OSError:
                resolved_root = root
            if resolved_root != root and _path_is_within(path, resolved_root, windows=windows):
                return True
    return False


def _check_posix_ancestry(
    paths_to_check: Sequence[Path], *, stat_fn: StatFn, self_uid: int, trusted_gids: Collection[int]
) -> bool:
    checked: set[Path] = set()
    for p in paths_to_check:
        if p in checked:
            continue
        checked.add(p)
        try:
            st = stat_fn(p)
        except OSError:
            return False
        if st.st_uid not in (0, self_uid) or (st.st_mode & stat.S_IWOTH) != 0:
            return False
        if (st.st_mode & stat.S_IWGRP) != 0 and st.st_gid not in trusted_gids:
            return False
    return True


def _check_trusted_file_mode(
    path: Path,
    resolved: Path,
    *,
    windows: bool,
    stat_fn: StatFn,
    access_fn: AccessFn,
    getuid_fn: UidFn | None,
    trusted_group_gids: Collection[int] | None,
) -> bool:
    try:
        st = stat_fn(resolved)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if windows:
        return resolved.suffix.lower() == ".exe"
    if (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)) == 0 or not access_fn(resolved, os.X_OK):
        return False
    uid_callable = getuid_fn if getuid_fn is not None else getattr(os, "getuid", lambda: 0)
    gids = trusted_group_gids if trusted_group_gids is not None else _default_trusted_group_gids()
    ancestors: list[Path] = [resolved, *resolved.parents]
    if path != resolved:
        ancestors.extend(path.parents)
    return _check_posix_ancestry(ancestors, stat_fn=stat_fn, self_uid=int(uid_callable()), trusted_gids=gids)


def is_trusted_node_path(
    path: Path,
    *,
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    temp_dirs: Sequence[Path] | None = None,
    trusted_roots: Sequence[Path] | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
    getuid_fn: UidFn | None = None,
    trusted_group_gids: Collection[int] | None = None,
    resolve_fn: ResolveFn | None = None,
    require_trusted_root: bool = True,
) -> Path | None:
    """Pre-execution trust gate for a candidate Node.js binary; returns resolved Path or None."""
    plat = detect_platform(platform)
    windows = plat == "windows"
    if not _is_absolute_path(path, windows=windows):
        return None
    e = env if env is not None else os.environ
    h = home if home is not None else Path.home()
    eff_temp = list(temp_dirs) if temp_dirs is not None else _default_temp_dirs(plat, e)
    eff_cwd = cwd
    if eff_cwd is None:
        try:
            eff_cwd = Path.cwd() if windows else Path.cwd().resolve()
        except OSError:
            eff_cwd = None
    eff_roots = list(trusted_roots) if trusted_roots is not None else default_trusted_roots(plat, home=h, env=e)

    if _is_in_disallowed_location(path, windows=windows, temp_dirs=eff_temp, cwd=eff_cwd, home=h):
        return None
    try:
        resolved = resolve_fn(path) if resolve_fn is not None else path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not _is_absolute_path(resolved, windows=windows):
        return None
    if _is_in_disallowed_location(resolved, windows=windows, temp_dirs=eff_temp, cwd=eff_cwd, home=h):
        return None
    if require_trusted_root and not _matches_trusted_roots(resolved, eff_roots, windows=windows, resolve_fn=resolve_fn):
        return None
    if not _check_trusted_file_mode(
        path, resolved, windows=windows, stat_fn=stat_fn, access_fn=access_fn,
        getuid_fn=getuid_fn, trusted_group_gids=trusted_group_gids,
    ):
        return None
    return resolved


def _safe_glob(base: Path, pattern: str) -> list[Path]:
    try:
        return sorted(base.glob(pattern)) if base.is_dir() else []
    except OSError:
        return []


def discover_node_candidates(
    platform: str | None = None,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    which_fn: WhichFn = shutil.which,
    extra_candidates: Sequence[Path] | None = None,
) -> list[Path]:
    """Return ordered candidate Node.js paths from trusted OS/package-manager roots."""
    plat = detect_platform(platform)
    h = home if home is not None else Path.home()
    e = env if env is not None else os.environ
    raw: list[Path] = list(extra_candidates or ())

    if plat == "macos":
        raw.extend([
            Path("/opt/homebrew/bin/node"), Path("/opt/homebrew/opt/node/bin/node"),
            *_safe_glob(Path("/opt/homebrew/opt"), "node@*/bin/node"),
            *_safe_glob(Path("/opt/homebrew/Cellar/node"), "*/bin/node"),
            *_safe_glob(Path("/opt/homebrew/Cellar"), "node@*/*/bin/node"),
            Path("/usr/local/bin/node"), Path("/usr/local/opt/node/bin/node"),
            *_safe_glob(Path("/usr/local/opt"), "node@*/bin/node"),
            *_safe_glob(Path("/usr/local/Cellar/node"), "*/bin/node"),
            *_safe_glob(Path("/usr/local/Cellar"), "node@*/*/bin/node"),
            Path("/opt/local/bin/node"), Path("/usr/bin/node"),
            *_safe_glob(h / ".nvm" / "versions" / "node", "v*/bin/node"),
            *_safe_glob(h / ".fnm" / "node-versions", "v*/installation/bin/node"),
            *_safe_glob(h / "Library" / "Application Support" / "fnm" / "node-versions", "v*/installation/bin/node"),
            *_safe_glob(h / ".volta" / "tools" / "image" / "node", "*/bin/node"),
            *_safe_glob(h / ".asdf" / "installs" / "nodejs", "*/bin/node"),
            *_safe_glob(h / ".local" / "share" / "mise" / "installs" / "node", "*/bin/node"),
            *_safe_glob(h / ".mise" / "installs" / "node", "*/bin/node"),
            h / ".local" / "bin" / "node",
        ])
    elif plat == "linux":
        raw.extend([
            Path("/usr/bin/node"), Path("/usr/local/bin/node"), Path("/opt/node/bin/node"),
            Path("/opt/nodejs/bin/node"), Path("/snap/node/current/bin/node"),
            Path("/home/linuxbrew/.linuxbrew/bin/node"), Path("/home/linuxbrew/.linuxbrew/opt/node/bin/node"),
            *_safe_glob(Path("/home/linuxbrew/.linuxbrew/opt"), "node@*/bin/node"),
            *_safe_glob(Path("/home/linuxbrew/.linuxbrew/Cellar/node"), "*/bin/node"),
            *_safe_glob(Path("/home/linuxbrew/.linuxbrew/Cellar"), "node@*/*/bin/node"),
            *_safe_glob(h / ".nvm" / "versions" / "node", "v*/bin/node"),
            *_safe_glob(h / ".fnm" / "node-versions", "v*/installation/bin/node"),
            *_safe_glob(h / ".local" / "share" / "fnm" / "node-versions", "v*/installation/bin/node"),
            *_safe_glob(h / ".volta" / "tools" / "image" / "node", "*/bin/node"),
            *_safe_glob(h / ".asdf" / "installs" / "nodejs", "*/bin/node"),
            *_safe_glob(h / ".local" / "share" / "mise" / "installs" / "node", "*/bin/node"),
            *_safe_glob(h / ".mise" / "installs" / "node", "*/bin/node"),
            h / ".local" / "bin" / "node",
        ])
    else:
        for key in ("ProgramFiles", "ProgramFiles(x86)"):
            if val := _env_get_ci(e, key):
                raw.append(Path(val) / "nodejs" / "node.exe")
        local_app_val = _env_get_ci(e, "LocalAppData")
        roam_app_val = _env_get_ci(e, "AppData")
        local_app = Path(local_app_val) if local_app_val else (h / "AppData" / "Local")
        roam_app = Path(roam_app_val) if roam_app_val else (h / "AppData" / "Roaming")
        raw.extend([
            local_app / "Programs" / "nodejs" / "node.exe",
            *_safe_glob(roam_app / "nvm", "v*/node.exe"),
            *_safe_glob(local_app / "nvm", "v*/node.exe"),
            *_safe_glob(roam_app / "fnm" / "node-versions", "v*/installation/node.exe"),
            *_safe_glob(local_app / "fnm" / "node-versions", "v*/installation/node.exe"),
            *_safe_glob(local_app / "Volta" / "tools" / "image" / "node", "*/node.exe"),
            *_safe_glob(h / ".volta" / "tools" / "image" / "node", "*/node.exe"),
            h / "scoop" / "apps" / "nodejs" / "current" / "node.exe",
            h / "scoop" / "apps" / "nodejs-lts" / "current" / "node.exe",
        ])

    if which_node := which_fn("node"):
        raw.append(Path(which_node))
    return _dedupe_paths(raw, windows=(plat == "windows"))


def _minimal_probe_env(platform: str, home: Path, env: Mapping[str, str]) -> dict[str, str]:
    if platform == "windows":
        return {
            "SYSTEMROOT": str(env.get("SYSTEMROOT") or r"C:\Windows"),
            "COMSPEC": str(env.get("COMSPEC") or r"C:\Windows\System32\cmd.exe"),
            "PATH": "",
        }
    return {"HOME": str(home), "PATH": "/usr/bin:/bin"}


def _parse_probe_payload(stdout: str, *, min_major: int) -> tuple[tuple[int, int, int], str, Path] | None:
    try:
        payload = json.loads(stdout.strip())
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    raw_ver, raw_exec = payload.get("v"), payload.get("e")
    if not isinstance(raw_ver, str) or not isinstance(raw_exec, str) or not raw_exec.strip():
        return None
    parsed = parse_node_version(raw_ver)
    if parsed is None or parsed[0] < min_major:
        return None
    return parsed, raw_ver, Path(raw_exec.strip())


def probe_node_candidate(
    path: Path,
    *,
    min_major: int = MIN_NODE_MAJOR,
    timeout_s: float = NODE_PROBE_TIMEOUT_SECONDS,
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    temp_dirs: Sequence[Path] | None = None,
    trusted_roots: Sequence[Path] | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
    getuid_fn: UidFn | None = None,
    trusted_group_gids: Collection[int] | None = None,
    resolve_fn: ResolveFn | None = None,
    run_fn: RunFn = subprocess.run,
) -> ResolvedNode | None:
    """Validate ``path`` before execution, probe version/execPath, and re-validate execPath."""
    plat = detect_platform(platform)
    h = home if home is not None else Path.home()
    e = env if env is not None else os.environ
    eff_roots = list(trusted_roots) if trusted_roots is not None else default_trusted_roots(plat, home=h, env=e)
    trust_kw: dict[str, object] = {
        "platform": plat, "home": h, "env": e, "cwd": cwd, "temp_dirs": temp_dirs,
        "trusted_roots": eff_roots, "stat_fn": stat_fn, "access_fn": access_fn,
        "getuid_fn": getuid_fn, "trusted_group_gids": trusted_group_gids,
        "resolve_fn": resolve_fn, "require_trusted_root": True,
    }
    resolved = is_trusted_node_path(path, **trust_kw)  # type: ignore[arg-type]
    if resolved is None:
        return None

    probe_cwd = str(PureWindowsPath(str(resolved)).parent) if plat == "windows" else str(resolved.parent)
    probe_kwargs: dict[str, object] = {
        "capture_output": True, "text": True, "timeout": timeout_s,
        "cwd": probe_cwd, "env": _minimal_probe_env(plat, h, e), "stdin": subprocess.DEVNULL,
    }
    if plat == "windows" and (sys.platform == "win32" or run_fn is not subprocess.run):
        probe_kwargs["creationflags"] = WINDOWS_CREATE_NO_WINDOW
    try:
        proc = run_fn([str(resolved), "-p", NODE_PROBE_EXPR], **probe_kwargs)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return None

    parsed_out = _parse_probe_payload(proc.stdout, min_major=min_major)
    if parsed_out is None:
        return None
    parsed_ver, raw_ver, exec_candidate = parsed_out
    trusted_exec = is_trusted_node_path(exec_candidate, **trust_kw)  # type: ignore[arg-type]
    if trusted_exec is None:
        return None

    emit_path = (
        path
        if _matches_trusted_roots(path, eff_roots, windows=(plat == "windows"), resolve_fn=resolve_fn)
        else trusted_exec
    )
    return ResolvedNode(path=emit_path, exec_path=trusted_exec, version=parsed_ver, version_str=raw_ver)


def resolve_trusted_node(
    *,
    min_major: int = MIN_NODE_MAJOR,
    timeout_s: float = NODE_PROBE_TIMEOUT_SECONDS,
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    temp_dirs: Sequence[Path] | None = None,
    trusted_roots: Sequence[Path] | None = None,
    candidates: Sequence[Path] | None = None,
    which_fn: WhichFn = shutil.which,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
    getuid_fn: UidFn | None = None,
    trusted_group_gids: Collection[int] | None = None,
    resolve_fn: ResolveFn | None = None,
    run_fn: RunFn = subprocess.run,
) -> ResolvedNode | None:
    """Resolve the highest compliant trusted Node.js executable on the host."""
    plat = detect_platform(platform)
    h = home if home is not None else Path.home()
    e = env if env is not None else os.environ
    eff_roots = list(trusted_roots) if trusted_roots is not None else default_trusted_roots(plat, home=h, env=e)
    cand_list = (
        list(candidates)
        if candidates is not None
        else discover_node_candidates(plat, home=h, env=e, which_fn=which_fn)
    )
    common_kw: dict[str, object] = {
        "platform": plat, "home": h, "env": e, "cwd": cwd, "temp_dirs": temp_dirs,
        "trusted_roots": eff_roots, "stat_fn": stat_fn, "access_fn": access_fn,
        "getuid_fn": getuid_fn, "trusted_group_gids": trusted_group_gids, "resolve_fn": resolve_fn,
    }
    best: ResolvedNode | None = None
    seen_resolved: set[str] = set()
    for cand in cand_list:
        trusted_resolved = is_trusted_node_path(cand, require_trusted_root=True, **common_kw)  # type: ignore[arg-type]
        if trusted_resolved is None:
            continue
        rkey = str(trusted_resolved).lower() if plat == "windows" else str(trusted_resolved)
        if rkey in seen_resolved:
            continue
        seen_resolved.add(rkey)
        probed = probe_node_candidate(cand, min_major=min_major, timeout_s=timeout_s, run_fn=run_fn, **common_kw)  # type: ignore[arg-type]
        if probed is not None and (best is None or probed.version > best.version):
            best = probed
    return best


def resolve_npm_for_node(
    node_bin: str | Path | None,
    *,
    platform: str | None = None,
    which_fn: WhichFn = shutil.which,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
) -> str | None:
    """Prefer ``npm`` sitting alongside ``node_bin`` before falling back to PATH."""
    plat = detect_platform(platform)
    if node_bin:
        parent = (
            Path(str(PureWindowsPath(str(node_bin)).parent))
            if plat == "windows"
            else Path(str(node_bin)).expanduser().parent
        )
        names = ("npm.cmd", "npm.exe", "npm") if plat == "windows" else ("npm",)
        for name in names:
            cand = parent / name
            if is_executable_file(cand, platform=plat, stat_fn=stat_fn, access_fn=access_fn):
                return str(cand)
    return which_fn("npm")
