"""Stdlib-only trusted Node.js runtime discovery and validation.

Resolves a compliant Node.js LTS executable (22.23.4+, 24.24.0+, 26.15.1+, or even >= 28)
from trusted fixed OS and package-manager roots without trusting PATH, CWD, or temp dirs.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from .platform import detect_platform

MIN_NODE_MAJOR = 22
# Minimum compliant Node.js patch versions by supported even major line.
COMPLIANT_NODE_FLOORS: dict[int, tuple[int, int, int]] = {
    22: (22, 23, 4),
    24: (24, 24, 0),
    26: (26, 15, 1),
}
NODE_VERSION_RE = re.compile(
    r"\Av(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)
NODE_PROBE_TIMEOUT_SECONDS = 5.0
NODE_PROBE_EXPR = "JSON.stringify({v:process.version,e:process.execPath})"
WINDOWS_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_PATH_ERRORS = (OSError, RuntimeError, RecursionError, ValueError, UnicodeError)
_CANDIDATE_ERRORS = (
    OSError,
    ValueError,
    UnicodeError,
    RuntimeError,
    RecursionError,
    TypeError,
    subprocess.SubprocessError,
)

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


@dataclass(frozen=True)
class ConfiguredNodeProbe:
    """Validation and compliance probe result for a user-configured ``node_bin``."""

    ok: bool
    path: Path | None = None
    version: tuple[int, int, int] | None = None
    version_str: str | None = None
    reason: str = ""


def parse_node_version(raw: str) -> tuple[int, int, int] | None:
    """Parse strict ``vMAJOR.MINOR.PATCH`` version strings; reject anything else."""
    if not isinstance(raw, str):
        return None
    match = NODE_VERSION_RE.fullmatch(raw)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_compliant_node_version(ver: tuple[int, ...]) -> tuple[bool, str]:
    """Return ``(ok, reason)`` for Node.js compliance floors shared by apply and verify."""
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
    if major < MIN_NODE_MAJOR:
        return False, f"EOL major (< {MIN_NODE_MAJOR})"
    return False, f"non-LTS odd major ({major}.x)"


def _dedupe_paths(paths: Sequence[Path], *, windows: bool) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for p in paths:
        key = str(p).lower() if windows else str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _has_invalid_path_chars(path: Path) -> bool:
    raw = str(path)
    if "\x00" in raw:
        return True
    try:
        raw.encode("utf-8")
    except UnicodeError:
        return True
    return False


def _is_absolute_path(path: Path, *, windows: bool) -> bool:
    if windows:
        return PureWindowsPath(str(path)).is_absolute() or path.is_absolute()
    return path.is_absolute()


def _posix_norm_path(path: Path) -> Path:
    norm = posixpath.normpath(str(path))
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return Path(norm)


def _windows_norm_parts(path: Path) -> tuple[str, ...]:
    raw = ntpath.normpath(str(path).replace("/", "\\"))
    return tuple(p.lower() for p in PureWindowsPath(raw).parts if p)


def _path_is_within(child: Path, parent: Path, *, windows: bool) -> bool:
    if windows:
        c_parts = _windows_norm_parts(child)
        p_parts = _windows_norm_parts(parent)
        return bool(p_parts) and len(c_parts) >= len(p_parts) and c_parts[: len(p_parts)] == p_parts
    try:
        return _posix_norm_path(child).is_relative_to(_posix_norm_path(parent))
    except ValueError:
        return False


def _is_filesystem_root(path: Path, *, windows: bool) -> bool:
    if windows:
        return len(_windows_norm_parts(path)) <= 1
    norm = _posix_norm_path(path)
    return norm.parent == norm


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


def _env_get_ci(env: Mapping[str, str], key: str) -> str:
    """Case-insensitive environment lookup (safe across Windows and POSIX test dicts)."""
    if key in env:
        return str(env.get(key) or "").strip()
    target = key.lower()
    for k, v in env.items():
        if k.lower() == target:
            return str(v or "").strip()
    return ""


def _default_temp_dirs(platform: str, env: Mapping[str, str]) -> list[Path]:
    raw: list[str] = []
    try:
        if td := tempfile.gettempdir():
            raw.append(td)
    except OSError:
        pass
    raw.extend(val for k in ("TMPDIR", "TEMP", "TMP") if (val := _env_get_ci(env, k)))
    if platform == "windows":
        sys_root = _env_get_ci(env, "SystemRoot") or r"C:\Windows"
        raw.extend((f"{sys_root}\\Temp", f"{sys_root}\\Tasks", r"C:\Windows\Temp", r"C:\Windows\Tasks"))
        if local_app := _env_get_ci(env, "LocalAppData"):
            raw.append(f"{local_app}\\Temp")
        if user_profile := _env_get_ci(env, "UserProfile"):
            raw.append(f"{user_profile}\\AppData\\Local\\Temp")
    else:
        raw.extend(("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"))
    paths: list[Path] = []
    for item in raw:
        p = Path(item)
        paths.append(p)
        if platform != "windows":
            try:
                paths.append(p.resolve(strict=False))
            except _PATH_ERRORS:
                pass
    return _dedupe_paths(paths, windows=(platform == "windows"))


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
    if _has_invalid_path_chars(path):
        return False
    plat = detect_platform(platform)
    try:
        st = stat_fn(path)
    except (OSError, ValueError, UnicodeError):
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if plat == "windows":
        return path.suffix.lower() in (".exe", ".cmd", ".bat")
    if (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)) == 0:
        return False
    try:
        return bool(access_fn(path, os.X_OK))
    except (OSError, ValueError, UnicodeError):
        return False


def is_valid_executable_path(
    path_str: str | Path | None,
    *,
    platform: str | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
) -> bool:
    """Return True if ``path_str`` is an absolute, existing, executable regular file."""
    raw = str(path_str or "").strip()
    if not raw:
        return False
    plat = detect_platform(platform)
    candidate = Path(raw).expanduser()
    if _has_invalid_path_chars(candidate):
        return False
    if not _is_absolute_path(candidate, windows=(plat == "windows")):
        return False
    return is_executable_file(candidate, platform=plat, stat_fn=stat_fn, access_fn=access_fn)


def _decode_subprocess_stream(raw: object) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace").strip()
    if isinstance(raw, str):
        return raw.strip()
    return ""


def probe_configured_node_version(
    path_str: str | Path | None,
    *,
    min_major: int = MIN_NODE_MAJOR,
    timeout_s: float = NODE_PROBE_TIMEOUT_SECONDS,
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
    run_fn: RunFn = subprocess.run,
) -> ConfiguredNodeProbe:
    """Validate that a configured ``node_bin`` is executable and meets Node.js compliance floors."""
    raw = str(path_str or "").strip()
    plat = detect_platform(platform)
    if not raw or not is_valid_executable_path(raw, platform=plat, stat_fn=stat_fn, access_fn=access_fn):
        return ConfiguredNodeProbe(ok=False, reason="is missing or not executable")

    candidate = Path(raw).expanduser()
    h = home if home is not None else Path.home()
    e = env if env is not None else os.environ
    probe_cwd = str(PureWindowsPath(str(candidate)).parent) if plat == "windows" else str(candidate.parent)
    probe_kwargs: dict[str, object] = {
        "capture_output": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout_s,
        "cwd": probe_cwd,
        "env": _minimal_probe_env(plat, h, e),
        "stdin": subprocess.DEVNULL,
    }
    if plat == "windows" and (sys.platform == "win32" or run_fn is not subprocess.run):
        probe_kwargs["creationflags"] = WINDOWS_CREATE_NO_WINDOW

    try:
        proc = run_fn([str(candidate), "--version"], **probe_kwargs)
    except _CANDIDATE_ERRORS as exc:
        return ConfiguredNodeProbe(ok=False, path=candidate, reason=f"failed `--version` ({exc})")

    stdout_text = _decode_subprocess_stream(proc.stdout)
    stderr_text = _decode_subprocess_stream(proc.stderr)
    if proc.returncode != 0:
        detail = (stdout_text or stderr_text)[:80] or f"exit {proc.returncode}"
        return ConfiguredNodeProbe(ok=False, path=candidate, reason=f"failed `--version` ({detail})")

    parsed = parse_node_version(stdout_text)
    if parsed is None:
        detail = (stdout_text or stderr_text)[:80] or "empty output"
        return ConfiguredNodeProbe(
            ok=False,
            path=candidate,
            version_str=stdout_text or None,
            reason=f"reported unrecognized Node version ({detail})",
        )

    compliant, comp_reason = is_compliant_node_version(parsed)
    if parsed[0] < min_major or not compliant:
        reason_detail = comp_reason or f"below minimum major {min_major}"
        return ConfiguredNodeProbe(
            ok=False,
            path=candidate,
            version=parsed,
            version_str=stdout_text,
            reason=f"reported noncompliant {stdout_text} ({reason_detail})",
        )
    return ConfiguredNodeProbe(ok=True, path=candidate, version=parsed, version_str=stdout_text, reason="")


def is_valid_configured_node_bin(
    path_str: str | Path | None,
    *,
    min_major: int = MIN_NODE_MAJOR,
    timeout_s: float = NODE_PROBE_TIMEOUT_SECONDS,
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
    run_fn: RunFn = subprocess.run,
) -> bool:
    """Return True if a configured ``node_bin`` is an absolute, executable, compliant Node.js binary."""
    return probe_configured_node_version(
        path_str,
        min_major=min_major,
        timeout_s=timeout_s,
        platform=platform,
        home=home,
        env=env,
        stat_fn=stat_fn,
        access_fn=access_fn,
        run_fn=run_fn,
    ).ok


def _is_in_disallowed_location(
    path: Path, *, windows: bool, temp_dirs: Sequence[Path], cwd: Path | None, home: Path
) -> bool:
    if any(_path_is_within(path, td, windows=windows) for td in temp_dirs):
        return True
    if cwd is None or _is_filesystem_root(cwd, windows=windows):
        return False
    if windows:
        c_parts = _windows_norm_parts(cwd)
        h_parts = _windows_norm_parts(home)
        if c_parts != h_parts:
            return _path_is_within(path, cwd, windows=True)
        p_parts = _windows_norm_parts(path)
        return len(p_parts) == len(c_parts) + 1 and p_parts[:-1] == c_parts
    c_norm = _posix_norm_path(cwd)
    h_norm = _posix_norm_path(home)
    if c_norm != h_norm:
        return _path_is_within(path, c_norm, windows=False)
    return _posix_norm_path(path).parent == c_norm


def _matches_trusted_roots(
    path: Path, roots: Sequence[Path], *, windows: bool, resolve_fn: ResolveFn | None = None
) -> bool:
    for root in roots:
        if _path_is_within(path, root, windows=windows):
            return True
        if not windows:
            try:
                resolved_root = resolve_fn(root) if resolve_fn is not None else root.resolve(strict=False)
            except _PATH_ERRORS:
                resolved_root = root
            if resolved_root != root and _path_is_within(path, resolved_root, windows=windows):
                return True
    return False


def _is_user_private_group(euid: int, egid: int, *, platform: str) -> bool:
    """Return True when ``egid`` is a Linux/WSL ``pam_umask`` private usergroup for non-root ``euid``."""
    if platform != "linux" or euid == 0 or egid == 0:
        return False
    try:
        import grp  # POSIX only
        import pwd  # POSIX only
    except ImportError:
        return False
    try:
        gr = grp.getgrgid(egid)
    except KeyError:
        # Synthetic/container UID/GID absent from /etc/group: allow only matching uid == gid.
        return euid == egid
    try:
        pw = pwd.getpwuid(euid)
    except KeyError:
        return euid == egid and not gr.gr_mem
    other_members = [m for m in gr.gr_mem if m and m != pw.pw_name]
    if other_members:
        return False
    return gr.gr_name == pw.pw_name


def _check_posix_ancestry(
    paths_to_check: Sequence[Path],
    *,
    stat_fn: StatFn,
    self_uid: int,
    trusted_gids: Collection[int],
    self_private_gid: int | None = None,
) -> bool:
    checked: set[Path] = set()
    for p in paths_to_check:
        if p in checked:
            continue
        checked.add(p)
        try:
            st = stat_fn(p)
        except (OSError, ValueError, UnicodeError, RuntimeError, RecursionError, TypeError):
            return False
        if st.st_uid not in (0, self_uid) or (st.st_mode & stat.S_IWOTH) != 0:
            return False
        if (st.st_mode & stat.S_IWGRP) != 0:
            if st.st_gid in trusted_gids:
                continue
            if (
                self_private_gid is not None
                and self_uid != 0
                and st.st_uid == self_uid
                and st.st_gid == self_private_gid
            ):
                continue
            return False
    return True


def _check_trusted_file_mode(
    path: Path,
    resolved: Path,
    *,
    platform: str,
    windows: bool,
    stat_fn: StatFn,
    access_fn: AccessFn,
    getuid_fn: UidFn | None,
    getgid_fn: UidFn | None,
    trusted_group_gids: Collection[int] | None,
) -> bool:
    try:
        st = stat_fn(resolved)
    except (OSError, ValueError, UnicodeError, RuntimeError, RecursionError, TypeError):
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if windows:
        return resolved.suffix.lower() == ".exe"
    try:
        is_exec = (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)) != 0 and bool(
            access_fn(resolved, os.X_OK)
        )
    except (OSError, ValueError, UnicodeError, RuntimeError, RecursionError, TypeError):
        return False
    if not is_exec:
        return False
    uid_callable = getuid_fn if getuid_fn is not None else getattr(os, "geteuid", getattr(os, "getuid", lambda: 0))
    gid_callable = getgid_fn if getgid_fn is not None else getattr(os, "getegid", getattr(os, "getgid", lambda: 0))
    euid = int(uid_callable())
    egid = int(gid_callable())
    gids = trusted_group_gids if trusted_group_gids is not None else _default_trusted_group_gids()
    private_gid = egid if _is_user_private_group(euid, egid, platform=platform) else None
    ancestors: list[Path] = [resolved, *resolved.parents]
    if path != resolved:
        ancestors.extend(path.parents)
    return _check_posix_ancestry(
        ancestors,
        stat_fn=stat_fn,
        self_uid=euid,
        trusted_gids=gids,
        self_private_gid=private_gid,
    )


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
    getgid_fn: UidFn | None = None,
    trusted_group_gids: Collection[int] | None = None,
    resolve_fn: ResolveFn | None = None,
    require_trusted_root: bool = True,
) -> Path | None:
    """Pre-execution trust gate for a candidate Node.js binary; returns resolved Path or None."""
    if _has_invalid_path_chars(path):
        return None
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
        except _PATH_ERRORS:
            eff_cwd = None
    eff_roots = list(trusted_roots) if trusted_roots is not None else default_trusted_roots(plat, home=h, env=e)

    if _is_in_disallowed_location(path, windows=windows, temp_dirs=eff_temp, cwd=eff_cwd, home=h):
        return None
    try:
        resolved = resolve_fn(path) if resolve_fn is not None else path.resolve(strict=True)
    except (*_PATH_ERRORS, TypeError):
        return None
    if _has_invalid_path_chars(resolved) or not _is_absolute_path(resolved, windows=windows):
        return None
    if _is_in_disallowed_location(resolved, windows=windows, temp_dirs=eff_temp, cwd=eff_cwd, home=h):
        return None
    if require_trusted_root and not _matches_trusted_roots(resolved, eff_roots, windows=windows, resolve_fn=resolve_fn):
        return None
    if not _check_trusted_file_mode(
        path,
        resolved,
        platform=plat,
        windows=windows,
        stat_fn=stat_fn,
        access_fn=access_fn,
        getuid_fn=getuid_fn,
        getgid_fn=getgid_fn,
        trusted_group_gids=trusted_group_gids,
    ):
        return None
    return resolved


def _safe_glob(base: Path, pattern: str) -> list[Path]:
    try:
        return sorted(base.glob(pattern)) if base.is_dir() else []
    except _PATH_ERRORS:
        return []


def discover_node_candidates(
    platform: str | None = None,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    which_fn: WhichFn | None = None,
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

    eff_which = which_fn if which_fn is not None else shutil.which
    if which_node := eff_which("node"):
        raw.append(Path(which_node))
    return _dedupe_paths(raw, windows=(plat == "windows"))


def _minimal_probe_env(platform: str, home: Path, env: Mapping[str, str]) -> dict[str, str]:
    if platform == "windows":
        return {
            "SYSTEMROOT": _env_get_ci(env, "SYSTEMROOT") or r"C:\Windows",
            "COMSPEC": _env_get_ci(env, "COMSPEC") or r"C:\Windows\System32\cmd.exe",
            "PATH": "",
        }
    return {"HOME": str(home), "PATH": "/usr/bin:/bin"}


def _parse_probe_payload(stdout: str, *, min_major: int) -> tuple[tuple[int, int, int], str, Path] | None:
    try:
        payload = json.loads(stdout.strip())
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None
    raw_ver, raw_exec = payload.get("v"), payload.get("e")
    if not isinstance(raw_ver, str) or not isinstance(raw_exec, str) or not raw_exec.strip():
        return None
    parsed = parse_node_version(raw_ver)
    if parsed is None or parsed[0] < min_major or not is_compliant_node_version(parsed)[0]:
        return None
    exec_path = Path(raw_exec.strip())
    if _has_invalid_path_chars(exec_path):
        return None
    return parsed, raw_ver, exec_path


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
    getgid_fn: UidFn | None = None,
    trusted_group_gids: Collection[int] | None = None,
    resolve_fn: ResolveFn | None = None,
    run_fn: RunFn = subprocess.run,
) -> ResolvedNode | None:
    """Validate ``path`` before execution, probe version/execPath, and re-validate execPath."""
    try:
        plat = detect_platform(platform)
        h = home if home is not None else Path.home()
        e = env if env is not None else os.environ
        eff_roots = list(trusted_roots) if trusted_roots is not None else default_trusted_roots(plat, home=h, env=e)
        trust_kw: dict[str, object] = {
            "platform": plat, "home": h, "env": e, "cwd": cwd, "temp_dirs": temp_dirs,
            "trusted_roots": eff_roots, "stat_fn": stat_fn, "access_fn": access_fn,
            "getuid_fn": getuid_fn, "getgid_fn": getgid_fn,
            "trusted_group_gids": trusted_group_gids,
            "resolve_fn": resolve_fn, "require_trusted_root": True,
        }
        resolved = is_trusted_node_path(path, **trust_kw)  # type: ignore[arg-type]
        if resolved is None:
            return None

        probe_cwd = str(PureWindowsPath(str(resolved)).parent) if plat == "windows" else str(resolved.parent)
        probe_kwargs: dict[str, object] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": timeout_s,
            "cwd": probe_cwd,
            "env": _minimal_probe_env(plat, h, e),
            "stdin": subprocess.DEVNULL,
        }
        if plat == "windows" and (sys.platform == "win32" or run_fn is not subprocess.run):
            probe_kwargs["creationflags"] = WINDOWS_CREATE_NO_WINDOW
        proc = run_fn([str(resolved), "-p", NODE_PROBE_EXPR], **probe_kwargs)
        raw_stdout = proc.stdout
        if isinstance(raw_stdout, bytes):
            stdout_text = raw_stdout.decode("utf-8", errors="replace")
        elif isinstance(raw_stdout, str):
            stdout_text = raw_stdout
        else:
            return None
        if proc.returncode != 0 or not stdout_text.strip():
            return None

        parsed_out = _parse_probe_payload(stdout_text, min_major=min_major)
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
    except _CANDIDATE_ERRORS:
        return None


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
    which_fn: WhichFn | None = None,
    stat_fn: StatFn = os.stat,
    access_fn: AccessFn = os.access,
    getuid_fn: UidFn | None = None,
    getgid_fn: UidFn | None = None,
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
        "getuid_fn": getuid_fn, "getgid_fn": getgid_fn,
        "trusted_group_gids": trusted_group_gids, "resolve_fn": resolve_fn,
    }
    best: ResolvedNode | None = None
    seen_resolved: set[str] = set()
    for cand in cand_list:
        try:
            trusted_resolved = is_trusted_node_path(cand, require_trusted_root=True, **common_kw)  # type: ignore[arg-type]
            if trusted_resolved is None:
                continue
            rkey = str(trusted_resolved).lower() if plat == "windows" else str(trusted_resolved)
            if rkey in seen_resolved:
                continue
            seen_resolved.add(rkey)
            probed = probe_node_candidate(
                cand, min_major=min_major, timeout_s=timeout_s, run_fn=run_fn, **common_kw
            )  # type: ignore[arg-type]
        except _CANDIDATE_ERRORS:
            continue
        if probed is not None and (best is None or probed.version > best.version):
            best = probed
    return best


def resolve_npm_for_node(
    node_bin: str | Path | None,
    *,
    platform: str | None = None,
    which_fn: WhichFn | None = None,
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
    eff_which = which_fn if which_fn is not None else shutil.which
    return eff_which("npm")
